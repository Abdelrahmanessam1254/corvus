package scenario

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"sync"
	"time"

	"corvus/control/internal/autoban"
	"corvus/control/internal/store"
)

// PollInterval is how often the Poller asks the gateway.
const PollInterval = 15 * time.Second

const (
	ringMinutes   = 24 * 60 // the per-minute counts kept in memory
	maxSamples    = 50      // samples kept per scenario (in memory)
	retainDays    = 30      // days of scenario_stats kept
	countersMeta  = "scenario_counters"
	engineCounter = "engine" // errors outside a scenario (gateway key "_")
)

// Sample is a hit as the console shows it: a would-be ban (mode sim) or a ban (on).
type Sample struct {
	Scenario string    `json:"scenario"`
	Key      string    `json:"key"` // client key: IPv4 address or IPv6 /64
	Host     string    `json:"host"`
	N        int       `json:"n"`
	WindowS  int       `json:"window_s"`
	Paths    []string  `json:"paths"`
	T        time.Time `json:"t"`
	Mode     string    `json:"mode"` // sim | on
}

// minute holds one minute's counts of a scenario (or, for the evictions, of the dicts).
type minute struct {
	min                        int64 // unix minute
	sim, on, drop, errs, evict int64
}

type ring [ringMinutes]minute

func (r *ring) add(now time.Time, f func(m *minute)) {
	m := now.Unix() / 60
	s := &r[m%ringMinutes]
	if s.min != m {
		*s = minute{min: m}
	}
	f(s)
}

// sum adds the minutes after since (whole minutes, at most a day).
func (r *ring) sum(since, now time.Time) minute {
	var out minute
	from, to := since.Unix()/60, now.Unix()/60
	for _, s := range r {
		if s.min > from && s.min <= to {
			out.sim += s.sim
			out.on += s.on
			out.drop += s.drop
			out.errs += s.errs
			out.evict += s.evict
		}
	}
	return out
}

// Poller reads the gateway's scenario counters and samples (status port /scenarios) and
// keeps what the console, /metrics and the alerts show: per-minute counts of the last
// 24 hours and the last samples (in memory, lost when corvus-control restarts), daily
// counts in the store (scenario_stats, 30 days), and totals since corvus-control
// started. The gateway's counters only grow until its shared memory is new (a new
// epoch); the last values read are kept in meta, so a restarted corvus-control neither
// counts a hit twice nor loses one.
type Poller struct {
	Store     *store.Store
	URL       string // e.g. http://127.0.0.1:9180/scenarios
	StatusKey string
	Client    *http.Client

	mu        sync.Mutex
	loaded    bool
	state     counterState
	rings     map[string]*ring // scenario id → counts; "" → evictions
	totals    map[string]int64 // "hits|<id>|<mode>", "drop|<id>", "err|<id>", "evict|<dict>"
	samples   map[string][]Sample
	lastPoll  time.Time
	lastError string
	lastPrune time.Time
}

// counterState is what the gateway reported last (meta "scenario_counters").
type counterState struct {
	Epoch string           `json:"epoch"`
	Last  map[string]int64 `json:"last"`
}

// report is the gateway's answer (corvus/scenario.lua report).
type report struct {
	Epoch string `json:"epoch"`
	N     map[string]struct {
		Sim   int64 `json:"sim"`
		Drop  int64 `json:"drop"`
		Sfull int64 `json:"sfull"`
	} `json:"n"`
	Err     map[string]int64 `json:"err"`
	Evict   map[string]int64 `json:"evict"`
	Samples json.RawMessage  `json:"samples"` // an empty list may arrive as {}
}

// gwSample is a sample record of the gateway.
type gwSample struct {
	IP     string   `json:"ip"`
	Host   string   `json:"host"`
	Window int      `json:"window"`
	T      int64    `json:"t"`
	Scn    string   `json:"scn"`
	K      string   `json:"k"`
	N      int      `json:"n"`
	Paths  []string `json:"paths"`
	Mode   string   `json:"m"`
}

func (p *Poller) init(ctx context.Context) {
	if p.rings == nil {
		p.rings, p.totals, p.samples = map[string]*ring{}, map[string]int64{}, map[string][]Sample{}
	}
	if !p.loaded && p.Store != nil {
		p.loaded = true
		if v, _ := p.Store.GetMeta(ctx, countersMeta); v != "" {
			_ = json.Unmarshal([]byte(v), &p.state)
		}
	}
	if p.state.Last == nil {
		p.state.Last = map[string]int64{}
	}
}

func (p *Poller) ringOf(id string) *ring {
	r := p.rings[id]
	if r == nil {
		r = &ring{}
		p.rings[id] = r
	}
	return r
}

// Run polls every interval until ctx ends. A gateway that is down or older (no such
// endpoint) is skipped quietly.
func (p *Poller) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := p.Poll(ctx, time.Now()); err != nil {
			slog.Debug("gateway scenario counters", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Poll reads the gateway's report once.
func (p *Poller) Poll(ctx context.Context, now time.Time) error {
	r, err := p.fetch(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.init(ctx)
	p.lastPoll = now
	if err != nil {
		p.lastError = err.Error()
		return err
	}
	p.lastError = ""
	p.note(ctx, r, now)
	if p.Store != nil && now.Sub(p.lastPrune) > 6*time.Hour {
		if err := p.Store.PruneScenarioStats(ctx, store.ScenarioDay(now.AddDate(0, 0, -retainDays))); err == nil {
			p.lastPrune = now
		}
	}
	return nil
}

func (p *Poller) fetch(ctx context.Context) (*report, error) {
	if p.URL == "" {
		return nil, fmt.Errorf("no gateway")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(autoban.StatusKeyHeader, p.StatusKey)
	c := p.Client
	if c == nil {
		c = &http.Client{Timeout: 3 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gateway answered %d", resp.StatusCode)
	}
	var r report
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

// note takes a report: counter increments since the last one (a new epoch or a smaller
// count starts again from zero) and the samples. Holds p.mu.
func (p *Poller) note(ctx context.Context, r *report, now time.Time) {
	fresh := r.Epoch != p.state.Epoch
	next := map[string]int64{}
	delta := func(name string, v int64) int64 {
		if v < 0 {
			v = 0
		}
		next[name] = v
		last, ok := p.state.Last[name]
		if fresh || !ok || v < last {
			return v
		}
		return v - last
	}
	day := store.ScenarioDay(now)
	for k, n := range r.N {
		d, ok := byKey(k)
		if !ok {
			continue
		}
		rg := p.ringOf(d.ID)
		if sim := delta("sim|"+k, n.Sim); sim > 0 {
			rg.add(now, func(m *minute) { m.sim += sim })
			p.totals["hits|"+d.ID+"|sim"] += sim
			if p.Store != nil {
				if err := p.Store.AddScenarioStats(ctx, day, d.ID, "sim", sim); err != nil {
					slog.Warn("scenario counts not stored", "scenario", d.ID, "err", err)
				}
			}
		}
		if drop := delta("drop|"+k, n.Drop); drop > 0 {
			rg.add(now, func(m *minute) { m.drop += drop })
			p.totals["drop|"+d.ID] += drop
			slog.Warn("behaviour scenario hits over the per-minute cap were dropped (nothing banned or sampled for them)", "scenario", d.ID, "hits", drop)
		}
		_ = delta("sfull|"+k, n.Sfull)
	}
	for k, n := range r.Err {
		id := engineCounter
		if d, ok := byKey(k); ok {
			id = d.ID
		} else if k != "_" {
			continue
		}
		if e := delta("err|"+k, n); e > 0 {
			p.ringOf(id).add(now, func(m *minute) { m.errs += e })
			p.totals["err|"+id] += e
			slog.Error("behaviour scenario failed in the gateway and is off in a worker until the next settings", "scenario", id, "errors", e)
		}
	}
	for dict, n := range r.Evict {
		if dict != "corvus_scn" && dict != "corvus_scn_sim" {
			continue
		}
		if e := delta("evict|"+dict, n); e > 0 {
			if dict == "corvus_scn" {
				p.ringOf("").add(now, func(m *minute) { m.evict += e })
			}
			p.totals["evict|"+dict] += e
		}
	}
	changed := fresh || len(next) != len(p.state.Last)
	for k, v := range next {
		if p.state.Last[k] != v {
			changed = true
		}
	}
	p.state = counterState{Epoch: r.Epoch, Last: next}
	if changed && p.Store != nil {
		raw, _ := json.Marshal(p.state)
		_ = p.Store.SetMeta(ctx, countersMeta, string(raw))
	}
	var samples []gwSample
	if t := bytes.TrimSpace(r.Samples); len(t) > 0 && t[0] == '[' {
		_ = json.Unmarshal(t, &samples)
	}
	for _, s := range samples {
		d, ok := byKey(s.K)
		if !ok {
			if d, ok = Lookup(s.Scn); !ok {
				continue
			}
		}
		smp := Sample{Scenario: d.ID, Key: sampleKey(s.IP), Host: s.Host, N: s.N, WindowS: s.Window, Paths: s.Paths, T: time.Unix(s.T, 0).UTC(), Mode: "sim"}
		if smp.Paths == nil {
			smp.Paths = []string{}
		}
		p.addSample(smp)
		slog.Info("scenario would ban", "scenario", d.ID, "key", s.IP, "host", s.Host, "n", s.N, "window_s", s.Window, "paths", smp.Paths)
	}
}

// sampleKey: the gateway's client key ("2001:0db8:0001:0002" for an IPv6 /64) as a ban
// key ("2001:db8:1:2::/64"), the form the ban list shows and POST /api/bans and the
// security exceptions accept; as is when it is neither.
func sampleKey(gw string) string {
	if k := autoban.HitKey(gw); k != "" {
		return k
	}
	return gw
}

func (p *Poller) addSample(s Sample) {
	l := append(p.samples[s.Scenario], s)
	if len(l) > maxSamples {
		l = l[len(l)-maxSamples:]
	}
	p.samples[s.Scenario] = l
}

// NoteEnforced counts a ban a scenario made (mode on) and keeps it as a sample.
func (p *Poller) NoteEnforced(ctx context.Context, h autoban.Hit, now time.Time) {
	d, ok := Lookup(h.Scenario)
	if !ok {
		return
	}
	p.mu.Lock()
	p.init(ctx)
	p.ringOf(d.ID).add(now, func(m *minute) { m.on++ })
	p.totals["hits|"+d.ID+"|on"]++
	paths := h.Paths
	if paths == nil {
		paths = []string{}
	}
	t := now.UTC()
	if h.T > 0 {
		t = time.Unix(h.T, 0).UTC()
	}
	p.addSample(Sample{Scenario: d.ID, Key: sampleKey(h.IP), Host: h.Host, N: h.N, WindowS: h.WindowS, Paths: paths, T: t, Mode: "on"})
	p.mu.Unlock()
	if p.Store != nil {
		if err := p.Store.AddScenarioStats(ctx, store.ScenarioDay(now), d.ID, "on", 1); err != nil {
			slog.Warn("scenario counts not stored", "scenario", d.ID, "err", err)
		}
	}
}

// Counts are a scenario's hits for the console.
type Counts struct {
	Sim24h     int64 `json:"sim_24h"`
	Sim7d      int64 `json:"sim_7d"`
	On24h      int64 `json:"on_24h"`
	On7d       int64 `json:"on_7d"`
	Dropped24h int64 `json:"dropped_24h"`
	Errors24h  int64 `json:"errors_24h"`
}

// Counts returns the counts of every built-in scenario: the last 24 hours from memory
// (since corvus-control started, at most a day), the last 7 days (today included) from
// the store.
func (p *Poller) Counts(ctx context.Context, now time.Time) map[string]Counts {
	out := map[string]Counts{}
	p.mu.Lock()
	p.init(ctx)
	for _, d := range Builtins {
		s := p.ringOf(d.ID).sum(now.Add(-24*time.Hour), now)
		out[d.ID] = Counts{Sim24h: s.sim, On24h: s.on, Dropped24h: s.drop, Errors24h: s.errs}
	}
	p.mu.Unlock()
	if p.Store != nil {
		if rows, err := p.Store.ScenarioStats(ctx, store.ScenarioDay(now.AddDate(0, 0, -6))); err == nil {
			for _, r := range rows {
				c, ok := out[r.Scenario]
				if !ok {
					continue
				}
				switch r.Mode {
				case "sim":
					c.Sim7d += r.Hits
				case "on":
					c.On7d += r.Hits
				}
				out[r.Scenario] = c
			}
		}
	}
	return out
}

// Samples returns the last samples of scenario id, newest first.
func (p *Poller) Samples(id string) []Sample {
	p.mu.Lock()
	defer p.mu.Unlock()
	l := p.samples[id]
	out := make([]Sample, len(l))
	for i, s := range l {
		out[len(l)-1-i] = s
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].T.After(out[j].T) })
	return out
}

// Totals are the counts since corvus-control started (for /metrics).
type Totals struct {
	Hits      map[string]map[string]int64 `json:"hits"`      // scenario → mode → hits
	Dropped   map[string]int64            `json:"dropped"`   // scenario → hits over the cap
	Errors    map[string]int64            `json:"errors"`    // scenario (or "engine") → errors
	Evictions map[string]int64            `json:"evictions"` // dict → entries pushed out
}

// Totals returns the counts since corvus-control started; every built-in scenario and
// dict is listed.
func (p *Poller) Totals() Totals {
	p.mu.Lock()
	defer p.mu.Unlock()
	t := Totals{Hits: map[string]map[string]int64{}, Dropped: map[string]int64{}, Errors: map[string]int64{}, Evictions: map[string]int64{}}
	for _, d := range Builtins {
		t.Hits[d.ID] = map[string]int64{"sim": p.totals["hits|"+d.ID+"|sim"], "on": p.totals["hits|"+d.ID+"|on"]}
		t.Dropped[d.ID] = p.totals["drop|"+d.ID]
		t.Errors[d.ID] = p.totals["err|"+d.ID]
	}
	if n := p.totals["err|"+engineCounter]; n > 0 {
		t.Errors[engineCounter] = n
	}
	for _, dict := range []string{"corvus_scn", "corvus_scn_sim"} {
		t.Evictions[dict] = p.totals["evict|"+dict]
	}
	return t
}

// Pressure returns what the gateway lost in the last window (at most a day): entries of
// corvus_scn pushed out, hits dropped over the per-minute cap, and scenario errors.
func (p *Poller) Pressure(window time.Duration, now time.Time) (evictions, dropped, errors int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rings == nil {
		return 0, 0, 0
	}
	if window < time.Minute {
		window = time.Minute
	}
	since := now.Add(-window)
	for id, r := range p.rings {
		s := r.sum(since, now)
		if id == "" {
			evictions += s.evict
			continue
		}
		dropped += s.drop
		errors += s.errs
	}
	return evictions, dropped, errors
}

// LastPoll returns when the gateway was last asked and the error of that poll ("" when
// it answered).
func (p *Poller) LastPoll() (time.Time, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastPoll, p.lastError
}
