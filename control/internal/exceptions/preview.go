package exceptions

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"corvus/control/internal/history"
	"corvus/control/internal/traffic"
)

// Limits of the impact preview (ADR-010 §6): the stored request log of the last 7 days,
// at most 500,000 records, 5 seconds, one preview at a time. It runs in corvus-control,
// never in the gateway's request path.
const (
	PreviewDays       = 7
	PreviewMaxRecords = 500_000
	PreviewBudget     = 5 * time.Second
	PreviewSamples    = 20
	previewMaxClients = 50_000
	previewMaxLine    = 64 << 10 // as history: longer lines are skipped
	// AttackShare above which the console says the matched traffic looks like an attack.
	AttackShare = 0.30
	checkEvery  = 1024 // records between two looks at the clock and the context
)

// ErrBusy: another preview is running (one at a time, never queued).
var ErrBusy = errors.New("another impact preview is running")

var slot = make(chan struct{}, 1)

// PreviewOpts bounds and parameterises a preview.
type PreviewOpts struct {
	Dir        string    // the stored request log (<data>/history/logs)
	Now        time.Time // end of the window
	Days       int       // days back (PreviewDays when 0)
	MaxRecords int       // PreviewMaxRecords when 0
	Budget     time.Duration
	MaxClients int                 // clients followed (previewMaxClients when 0)
	Mask       func(string) string // addresses in samples (nil: as logged)
	// Skips are the exception's skip ids, categories expanded (detections.Expand).
	Skips []string
	open  func(string) (io.ReadCloser, error) // tests
}

// Sample is one record the exception would have changed.
type Sample struct {
	TS        float64 `json:"ts"`
	Host      string  `json:"host"`
	Method    string  `json:"method"`
	Path      string  `json:"path"`
	Status    int     `json:"status"`
	IP        string  `json:"ip"`
	Detection string  `json:"detection"`
	Why       string  `json:"why,omitempty"`
	RID       string  `json:"rid,omitempty"`
}

// PreviewResult is what the exception would have changed in the window read.
type PreviewResult struct {
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Files   int       `json:"files"`   // day files read
	Scanned int       `json:"scanned"` // records read in the window
	InScope int       `json:"in_scope"`
	// Records in scope the exception would have changed: a detection or check it skips.
	Skipped int `json:"skipped"`
	// Of those, the ones a skipped check refused or challenged (they would have reached
	// the next check, or the site).
	Refused int `json:"refused"`
	// Distinct clients (ClientKey: IPv4 address, IPv6 /64) of the skipped records, and how
	// many of them were banned after their first skipped request or sent a request with
	// a detection the exception does not skip.
	Clients         int      `json:"clients"`
	LaterBanned     int      `json:"later_banned"`
	OtherDetections int      `json:"other_detections"`
	AttackClients   int      `json:"attack_clients"`
	AttackShare     float64  `json:"attack_share"`
	AttackWarning   bool     `json:"attack_warning"`
	ClientsCapped   bool     `json:"clients_capped,omitempty"`
	Samples         []Sample `json:"samples"`
	Approx          []string `json:"approx"`              // approximation flags (Approx*)
	Truncated       string   `json:"truncated,omitempty"` // "records" or "time": partial counts
	ElapsedMS       int64    `json:"elapsed_ms"`
}

// slimRecord: the fields of a stored record (traffic.Record) the preview reads; the
// others (User-Agent, referrer, UTM values …) are not decoded.
type slimRecord struct {
	T   float64 `json:"t"`
	H   string  `json:"h"`
	M   string  `json:"m"`
	U   string  `json:"u"`
	S   int     `json:"s"`
	IP  string  `json:"ip"`
	X   string  `json:"x"`
	BD  string  `json:"bd"`
	R   string  `json:"r"`
	BN  string  `json:"bn"`
	RL  string  `json:"rl"`
	WR  string  `json:"wr"`
	CC  string  `json:"cc"`
	RID string  `json:"rid"`
	WHY string  `json:"why"`
}

type clientStat struct {
	firstSkip, lastBan float64
	other              bool
}

// Preview replays the stored request log of the window against the exception's scope
// (m) and skips. It holds the only preview slot (ErrBusy when taken) and stops when ctx
// ends (ctx.Err(): nothing is returned), at opts.MaxRecords or when opts.Budget is spent
// (partial counts, Truncated set). Files are named by date only; a missing day, a file
// being rotated or compressed, a truncated .gz and over-long or unreadable lines end or
// skip that part quietly.
func Preview(ctx context.Context, opts PreviewOpts, m *Matcher) (*PreviewResult, error) {
	select {
	case slot <- struct{}{}:
		defer func() { <-slot }()
	default:
		return nil, ErrBusy
	}
	if opts.Days <= 0 {
		opts.Days = PreviewDays
	}
	if opts.MaxRecords <= 0 {
		opts.MaxRecords = PreviewMaxRecords
	}
	if opts.Budget <= 0 {
		opts.Budget = PreviewBudget
	}
	if opts.MaxClients <= 0 {
		opts.MaxClients = previewMaxClients
	}
	open := opts.open
	if open == nil {
		open = func(p string) (io.ReadCloser, error) { return history.OpenLog(p) }
	}
	start := time.Now()
	deadline := start.Add(opts.Budget)
	now := opts.Now.UTC()
	from := now.Add(-time.Duration(opts.Days) * 24 * time.Hour)
	res := &PreviewResult{From: from, To: now, Samples: []Sample{}, Approx: []string{}}
	p := previewRun{
		res: res, m: m, opts: &opts, skips: map[string]bool{}, approx: map[string]bool{}, scratch: map[string]bool{},
		clients: map[string]*clientStat{}, from: float64(from.UnixMilli()) / 1000, to: float64(now.Add(time.Minute).UnixMilli()) / 1000,
	}
	for h := range m.hosts {
		k, _ := json.Marshal(h)
		p.hostKeys = append(p.hostKeys, append([]byte(`"h":`), k...))
	}
	for _, s := range opts.Skips {
		p.skips[s] = true
		if s == "autoban" || strings.HasPrefix(s, "scenario:") {
			p.approx[ApproxFeature] = true
		}
	}
	// newest day first: when the record limit or the budget cuts the run short, the
	// counts cover the most recent traffic. The window starts opts.Days before now, on
	// the date of now-opts.Days: Days+1 day files (older records in it are skipped).
	for d := 0; d <= opts.Days && res.Truncated == ""; d++ {
		day := now.Add(-time.Duration(d) * 24 * time.Hour).Format("2006-01-02")
		for _, name := range []string{"access-" + day + ".jsonl", "access-" + day + ".jsonl.gz"} {
			f, err := open(filepath.Join(opts.Dir, name))
			if err != nil {
				continue // missing (or not gzip data): try the other name, or nothing that day
			}
			res.Files++
			err = p.read(ctx, f, deadline)
			f.Close()
			if err != nil {
				return nil, err
			}
			break // a day has one file; while it is being compressed both exist
		}
	}
	p.finish()
	res.ElapsedMS = time.Since(start).Milliseconds()
	return res, nil
}

type previewRun struct {
	res      *PreviewResult
	m        *Matcher
	opts     *PreviewOpts
	skips    map[string]bool
	approx   map[string]bool
	clients  map[string]*clientStat
	hostKeys [][]byte // `"h":"<first domain>"` of the hosts in scope
	scratch  map[string]bool
	from, to float64
	n        int
}

func (p *previewRun) read(ctx context.Context, f io.Reader, deadline time.Time) error {
	br := bufio.NewReaderSize(f, previewMaxLine)
	for {
		p.n++
		if p.n%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
			if time.Now().After(deadline) {
				p.res.Truncated = "time"
				return nil
			}
		}
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) { // longer than any record: skip it
				_, err = br.ReadSlice('\n')
			}
			if err == nil {
				continue
			}
		}
		if len(line) > 1 && !p.irrelevant(line) {
			var sr slimRecord
			if json.Unmarshal(line, &sr) == nil && sr.T >= p.from && sr.T <= p.to {
				p.res.Scanned++
				r := traffic.Record{T: sr.T, H: sr.H, M: sr.M, U: sr.U, S: sr.S, IP: sr.IP, X: sr.X, BD: sr.BD, R: sr.R,
					BN: sr.BN, RL: sr.RL, WR: sr.WR, CC: sr.CC, RID: sr.RID, WHY: sr.WHY}
				p.add(&r)
				if p.res.Scanned >= p.opts.MaxRecords {
					p.res.Truncated = "records"
					return nil
				}
			}
		}
		if err != nil {
			return nil // end of file, a half-written last line or a truncated .gz
		}
	}
}

var (
	emptyX  = []byte(`"x":""`)
	emptyBD = []byte(`"bd":""`)
	emptyBN = []byte(`"bn":""`)
	emptyR  = []byte(`"r":""`)
)

// irrelevant reports, without decoding it, whether a stored record can change nothing:
// it is not on a host of the scope and recorded no detection, rule match or ban (those
// count for the client). It is counted as read. A string value cannot contain these
// byte sequences (its quotes are escaped), and a record without the fields is decoded.
func (p *previewRun) irrelevant(line []byte) bool {
	if p.m.all {
		return false
	}
	for _, h := range p.hostKeys {
		if bytes.Contains(line, h) {
			return false
		}
	}
	if !bytes.Contains(line, emptyX) || !bytes.Contains(line, emptyBD) || !bytes.Contains(line, emptyBN) || !bytes.Contains(line, emptyR) {
		return false
	}
	p.res.Scanned++
	return true
}

// covered reports whether the skip set covers a detection or deciding check id.
func (p *previewRun) covered(id, where string) bool {
	if id == "" {
		return false
	}
	if p.skips[id] {
		return true
	}
	switch {
	case strings.HasPrefix(id, "exploits:"):
		return p.skips["exploits"]
	case strings.HasPrefix(id, "body:"):
		return p.skips["body"]
	case id == "challenge":
		// "challenge" covers every challenge; the others only their own
		return (where == "under_attack" && p.skips["under_attack"]) || (where == "bot" && p.skips["bot"])
	case id == "under_attack":
		return p.skips["challenge"]
	}
	return false
}

func (p *previewRun) add(r *traffic.Record) {
	v := ViewOf(r)
	dets := v.Detections()
	decID, decWhere := v.Deciding()
	hit, refused := false, false
	other := false
	for _, d := range dets {
		if p.covered(d, "") {
			hit = true
		} else {
			other = true
		}
	}
	if p.covered(decID, decWhere) {
		hit, refused = true, true
	} else if strings.HasPrefix(decID, "rule:") {
		other = true // a block rule refused it
	}
	clear(p.scratch)
	inScope := p.m.Match(r, p.scratch)
	if inScope {
		p.res.InScope++
		if hit {
			for a := range p.scratch {
				p.approx[a] = true
			}
		}
	}
	skipped := inScope && hit
	if skipped {
		p.res.Skipped++
		if refused {
			p.res.Refused++
		}
		p.sample(r, dets, decID)
	}
	banned := v.Banned()
	if !skipped && !banned && !other {
		return
	}
	key := traffic.ClientKey(r.IP)
	cs := p.clients[key]
	if cs == nil {
		if len(p.clients) >= p.opts.MaxClients {
			p.res.ClientsCapped = true
			return
		}
		cs = &clientStat{}
		p.clients[key] = cs
	}
	if skipped && (cs.firstSkip == 0 || r.T < cs.firstSkip) {
		cs.firstSkip = r.T
	}
	if banned && r.T > cs.lastBan {
		cs.lastBan = r.T
	}
	if other { // also a detection of a skipped request the exception does not cover
		cs.other = true
	}
}

func (p *previewRun) sample(r *traffic.Record, dets []string, decID string) {
	det := decID
	for _, d := range dets {
		if p.covered(d, "") {
			det = d
			break
		}
	}
	ip := r.IP
	if p.opts.Mask != nil {
		ip = p.opts.Mask(ip)
	}
	s := Sample{TS: r.T, Host: r.H, Method: r.M, Path: r.U, Status: r.S, IP: ip, Detection: det, Why: r.WHY, RID: r.RID}
	ss := p.res.Samples
	if len(ss) < PreviewSamples {
		p.res.Samples = append(ss, s)
		return
	}
	// keep the newest: replace the oldest when this one is newer
	oldest := 0
	for i := range ss {
		if ss[i].TS < ss[oldest].TS {
			oldest = i
		}
	}
	if s.TS > ss[oldest].TS {
		ss[oldest] = s
	}
}

func (p *previewRun) finish() {
	res := p.res
	for _, cs := range p.clients {
		if cs.firstSkip == 0 {
			continue
		}
		res.Clients++
		banned := cs.lastBan > cs.firstSkip
		if banned {
			res.LaterBanned++
		}
		if cs.other {
			res.OtherDetections++
		}
		if banned || cs.other {
			res.AttackClients++
		}
	}
	if res.Clients > 0 {
		res.AttackShare = float64(res.AttackClients) / float64(res.Clients)
	}
	res.AttackWarning = res.AttackShare > AttackShare
	sort.Slice(res.Samples, func(i, j int) bool { return res.Samples[i].TS > res.Samples[j].TS })
	for a := range p.approx {
		res.Approx = append(res.Approx, a)
	}
	slices.Sort(res.Approx)
}

// HoldSlotForTest takes the preview slot as a running preview would, so tests of the
// callers can check the busy answer; call the returned function to give it back.
func HoldSlotForTest() (release func()) {
	slot <- struct{}{}
	return func() { <-slot }
}
