// Package autoban bans client IPs that keep triggering security detections
// (fail2ban-style) and pushes the active ban list to the gateway's shared memory.
package autoban

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"corvus/control/internal/netcfg"
	"corvus/control/internal/store"
	"corvus/control/internal/traffic"
)

// Settings are stored in meta "autoban".
type Settings struct {
	Enabled        bool     `json:"enabled"`
	Threshold      int      `json:"threshold"`       // detections from one IP within the window
	WindowS        int      `json:"window_s"`        // detection window (at most maxWindowS)
	DurationS      int      `json:"duration_s"`      // first ban; doubles for repeat offenders up to MaxDurationS
	MaxDurationS   int      `json:"max_duration_s"`  // longest automatic ban (up to 30 days)
	PermanentAfter int      `json:"permanent_after"` // ban permanently from this offense on; 0 = never
	IncludeScans   bool     `json:"include_scans"`   // also ban "possible scanner" IPs (many 4xx)
	ScanThreshold  int      `json:"scan_threshold"`
	Exempt         []string `json:"exempt"` // CIDRs never banned automatically

	// ScanExclude: hosts ("app.example.com") or path prefixes on a host
	// ("app.example.com/api/auth/") whose 4xx responses are not counted toward the
	// scanner check (scanexclude.go). Every other check still applies to them.
	ScanExclude []string `json:"scan_exclude"`

	// Bad behaviour (BunkerWeb-style): the gateway counts responses with one of these
	// status codes per client IP and proxy host, and bans the IP immediately once
	// BadBehaviourThreshold is reached within BadBehaviourWindowS. Requires Enabled.
	BadBehaviour          bool  `json:"bad_behaviour"`
	BadBehaviourCodes     []int `json:"bad_behaviour_codes"`
	BadBehaviourThreshold int   `json:"bad_behaviour_threshold"`
	BadBehaviourWindowS   int   `json:"bad_behaviour_window_s"`
	// BadBehaviourExclude: hosts or path prefixes on a host (same format as ScanExclude)
	// whose responses are not counted as bad behaviour, e.g. an app that keeps retrying
	// an expired token. Every other check still applies to them. Unlike ScanExclude, the
	// gateway matches the domain the request names ("*.suffix": its subdomains), not the
	// proxy host serving it, so other domains of the same host are still counted.
	BadBehaviourExclude []string `json:"bad_behaviour_exclude"`
}

// DefaultBadBehaviourCodes are the response codes counted as bad behaviour by default.
var DefaultBadBehaviourCodes = []int{400, 401, 403, 404, 405, 429, 444}

func DefaultSettings() Settings {
	return Settings{Enabled: true, Threshold: 20, WindowS: 600, DurationS: 900, MaxDurationS: 7 * 86400, IncludeScans: false, ScanThreshold: 200, ScanExclude: []string{}, Exempt: []string{},
		BadBehaviour: false, BadBehaviourCodes: append([]int(nil), DefaultBadBehaviourCodes...), BadBehaviourThreshold: 10, BadBehaviourWindowS: 60, BadBehaviourExclude: []string{}}
}

// maxWindowS is the longest detection window: the per-IP counts behind the checks
// (traffic.Collector EventsByIP and IPCounts) keep one hour.
const maxWindowS = 3600

// maxDuration is the upper limit for any automatic ban; offense history is kept as long
// so repeat offenders are recognised.
const maxDuration = 30 * 24 * time.Hour

// Detection kinds that count toward a ban (bans themselves do not).
// Matches of security rules in Log mode ("rule_logged") are not counted: operators use Log to
// try a rule on real traffic, and the visitors it matches are not attackers.
var Kinds = traffic.SourceKinds

func Load(ctx context.Context, s *store.Store) Settings {
	set := DefaultSettings()
	if v, _ := s.GetMeta(ctx, "autoban"); v != "" {
		_ = json.Unmarshal([]byte(v), &set)
	}
	if set.Exempt == nil {
		set.Exempt = []string{}
	}
	if set.ScanExclude == nil {
		set.ScanExclude = []string{}
	}
	if set.BadBehaviourExclude == nil {
		set.BadBehaviourExclude = []string{}
	}
	if set.WindowS > maxWindowS {
		set.WindowS = maxWindowS // stored when longer windows were accepted
	}
	return set
}

// Validate normalises s.
func Validate(s *Settings) error {
	if s.Threshold < 3 || s.Threshold > 100000 {
		return fmt.Errorf("threshold must be 3-100000")
	}
	if s.WindowS < 60 || s.WindowS > maxWindowS {
		return fmt.Errorf("window must be 60-3600 seconds")
	}
	if s.DurationS < 60 || s.DurationS > int(maxDuration.Seconds()) {
		return fmt.Errorf("ban duration must be 60 seconds to 30 days")
	}
	if s.MaxDurationS == 0 {
		s.MaxDurationS = 7 * 86400
	}
	if s.MaxDurationS < s.DurationS || s.MaxDurationS > int(maxDuration.Seconds()) {
		return fmt.Errorf("maximum ban duration must be between the first ban duration and 30 days")
	}
	if s.PermanentAfter != 0 && (s.PermanentAfter < 2 || s.PermanentAfter > 100) {
		return fmt.Errorf("permanent ban must start at offense 2-100 (0 = never)")
	}
	if s.ScanThreshold == 0 {
		s.ScanThreshold = 200
	}
	if s.ScanThreshold < 20 {
		return fmt.Errorf("scanner threshold must be at least 20")
	}
	if len(s.BadBehaviourCodes) == 0 {
		s.BadBehaviourCodes = append([]int(nil), DefaultBadBehaviourCodes...)
	}
	seen := map[int]bool{}
	codes := make([]int, 0, len(s.BadBehaviourCodes))
	for _, c := range s.BadBehaviourCodes {
		if c < 400 || c > 599 {
			return fmt.Errorf("bad behaviour status codes must be 400-599")
		}
		if !seen[c] {
			seen[c] = true
			codes = append(codes, c)
		}
	}
	if len(codes) > 30 {
		return fmt.Errorf("at most 30 bad behaviour status codes")
	}
	sort.Ints(codes)
	s.BadBehaviourCodes = codes
	if s.BadBehaviourThreshold == 0 {
		s.BadBehaviourThreshold = 10
	}
	if s.BadBehaviourThreshold < 3 || s.BadBehaviourThreshold > 100000 {
		return fmt.Errorf("bad behaviour threshold must be 3-100000")
	}
	if s.BadBehaviourWindowS == 0 {
		s.BadBehaviourWindowS = 60
	}
	if s.BadBehaviourWindowS < 10 || s.BadBehaviourWindowS > 3600 {
		return fmt.Errorf("bad behaviour window must be 10-3600 seconds")
	}
	se, err := normalizeScanExclude(s.ScanExclude)
	if err != nil {
		return err
	}
	s.ScanExclude = se
	be, err := normalizeExclude(s.BadBehaviourExclude, "bad behaviour exclusion")
	if err != nil {
		return err
	}
	s.BadBehaviourExclude = be
	ex, err := netcfg.NormalizeCIDRs(s.Exempt)
	if err != nil {
		return err
	}
	s.Exempt = ex
	return nil
}

type Service struct {
	Store   *store.Store
	Traffic *traffic.Collector
	PushURL string // gateway status endpoint, e.g. http://127.0.0.1:9180/bans
	HitsURL string // pending bad-behaviour bans, e.g. http://127.0.0.1:9180/bad-behaviour
	// StatusKey is sent with every request to the gateway (StatusKeyHeader).
	StatusKey string
	Client    *http.Client
	// OnGatewayRestart (may be nil) is called when the gateway's shared-memory epoch
	// changes (it restarted with empty shared memory), so other services that push to it
	// (under attack mode) can push at once.
	OnGatewayRestart func()
	// SeedFile (optional) receives the ban list after each push that changed it; the
	// gateway loads it when it starts with empty shared memory (rules.lua seed_bans), so
	// bans apply before corvus-control's first push reaches it.
	SeedFile string
	// SnapshotDir (optional) receives the ban list for TCP/UDP streams as a range file
	// (snapshot.go), written whatever happens to the push.
	SnapshotDir string
	// Scenarios (optional) are the behaviour scenarios: their settings ride along with
	// the ban list, and their gateway hits are recorded like bad-behaviour ones.
	Scenarios ScenarioHooks

	snapMu    sync.Mutex
	snap      *snapshot
	snapRetry time.Time // a snapshot change waits until then (SnapshotMinInterval)

	mu      sync.Mutex
	trigger chan struct{}
	acks    map[string]string // processed gateway hits (ip → hit id), confirmed with the next push

	// push state (see sync): what the gateway holds after the last successful push
	tracker  PushTracker
	lastKeys map[string]int64 // ban list of the last successful push; nil = unknown
	lastHash string           // payload hash (without "now") of the last successful push
	lastFull time.Time        // last successful push with a full sweep on the gateway
	forced   bool             // push in the next round even when unchanged (Trigger)
	resync   bool             // next push makes the gateway sweep its whole store
	epoch    string           // gateway shared-memory epoch (changes when it restarts)
}

// FullSyncEvery is the longest time between pushes that make the gateway sweep its
// whole ban store (and so the longest an unchanged list goes without being pushed).
// In between only changes are pushed.
const FullSyncEvery = 5 * time.Minute

// SyncStatus reports how the ban list reaches the gateway (last success, last error).
func (s *Service) SyncStatus() PushStatus {
	return s.tracker.Status()
}

// Trigger re-evaluates and pushes soon (after manual changes).
func (s *Service) Trigger() {
	s.mu.Lock()
	if s.trigger == nil {
		s.trigger = make(chan struct{}, 1)
	}
	s.forced = true
	ch := s.trigger
	s.mu.Unlock()
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *Service) Run(ctx context.Context) {
	s.Trigger()
	s.mu.Lock()
	ch := s.trigger
	s.mu.Unlock()
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	// trailing write of the stream ban file: a change within SnapshotMinInterval of the
	// last write is written when the interval ends, not at the next round
	snapTimer := time.NewTimer(time.Hour)
	snapTimer.Stop()
	snapArmed := time.Time{}
	defer snapTimer.Stop()
	lastPrune := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-ch:
		case <-snapTimer.C:
			snapArmed = time.Time{}
			if err := s.writeSnapshotNow(ctx, time.Now(), false); err != nil {
				slog.Warn("stream ban list not written", "err", err)
			}
			s.armSnapshot(snapTimer, &snapArmed)
			continue
		}
		now := time.Now()
		if hits, err := s.Pull(ctx); err != nil {
			slog.Debug("bad behaviour poll failed", "err", err)
		} else if len(hits) > 0 {
			s.RecordHits(ctx, now, hits)
		}
		s.Evaluate(ctx, now)
		_, _ = s.sync(ctx, now, false) // failures are logged by the tracker
		s.armSnapshot(snapTimer, &snapArmed)
		if now.Sub(lastPrune) > time.Hour {
			_ = s.Store.PruneBans(ctx, now.Add(-maxDuration))
			lastPrune = now
		}
	}
}

// armSnapshot arms the trailing-write timer when a stream ban file change waits.
func (s *Service) armSnapshot(t *time.Timer, armed *time.Time) {
	at := s.snapshotRetry()
	if at.IsZero() || at.Equal(*armed) {
		return
	}
	t.Stop()
	select { // drain a fire that raced with Stop
	case <-t.C:
	default:
	}
	t.Reset(max(time.Until(at), 0))
	*armed = at
}

// Evaluate bans clients over the thresholds (IPv4 addresses, IPv6 /64s); returns the
// bans made in this round.
func (s *Service) Evaluate(ctx context.Context, now time.Time) []string {
	set := Load(ctx, s.Store)
	// the exclusions also keep the "possible scanner" alert quiet, so they apply even
	// with automatic bans off
	s.applyScanExclude(ctx, set)
	if !set.Enabled || s.Traffic == nil {
		return nil
	}
	var nets []*net.IPNet
	for _, c := range set.Exempt {
		if _, n, err := net.ParseCIDR(c); err == nil {
			nets = append(nets, n)
		}
	}
	active := map[string]bool{}
	if list, err := s.Store.ActiveBans(ctx, now); err == nil {
		for _, b := range list {
			active[b.IP] = true
		}
	}
	type cand struct {
		ip, reason string
		n          int64
		scan       bool // from the scanner check (4xx responses), not detections
	}
	var cands []cand
	window := time.Duration(set.WindowS) * time.Second
	for ip, a := range eventsByKey(s.Traffic, now.Add(-window), Kinds...) {
		if a.Count >= int64(set.Threshold) {
			kinds := make([]string, 0, len(a.Kinds))
			for k := range a.Kinds {
				kinds = append(kinds, k)
			}
			sort.Strings(kinds)
			cands = append(cands, cand{ip, fmt.Sprintf("%d security detections in %s (%s)", a.Count, window, strings.Join(kinds, ", ")), a.Count, false})
		}
	}
	if set.IncludeScans {
		for ip, a := range countsByKey(s.Traffic, window, now) {
			if a.S4xx >= int64(set.ScanThreshold) && a.S4xx*2 >= a.Requests {
				cands = append(cands, cand{ip, fmt.Sprintf("possible scanner: %d of %d responses were 4xx in %s", a.S4xx, a.Requests, window), a.S4xx, true})
			}
		}
	}
	var banned []string
	for _, c := range cands {
		if active[c.ip] || exemptKey(c.ip, nets) {
			continue
		}
		offenses := 1
		if old, err := s.Store.BanByIP(ctx, c.ip); err == nil {
			offenses = old.Offenses + 1
			// A ban that ended within the window (expired or lifted by an operator):
			// only what the IP did after it ended counts (detections, or 4xx responses
			// for a scanner), so an unbanned IP is not re-banned for what it did before.
			if old.ExpiresAt != nil && old.ExpiresAt.After(now.Add(-window)) {
				if c.scan {
					a := countsByKey(s.Traffic, now.Sub(*old.ExpiresAt), now)[c.ip]
					if a.S4xx < int64(set.ScanThreshold) || a.S4xx*2 < a.Requests {
						continue
					}
				} else if a := eventsByKey(s.Traffic, *old.ExpiresAt, Kinds...)[c.ip]; a == nil || a.Count < int64(set.Threshold) {
					continue
				}
			}
		}
		active[c.ip] = true
		b := &store.IPBan{IP: c.ip, Reason: c.reason, Source: "auto", Offenses: offenses, ExpiresAt: banUntil(set, offenses, now)}
		if err := s.Store.UpsertBan(ctx, b); err != nil {
			slog.Error("auto ban failed", "ip", c.ip, "err", err)
			continue
		}
		until := "permanent"
		if b.ExpiresAt != nil {
			until = b.ExpiresAt.Format(time.RFC3339)
		}
		_ = s.Store.Audit(ctx, nil, "ban.auto", c.ip, map[string]any{"reason": c.reason, "until": until, "offenses": offenses}, "")
		slog.Warn("IP banned automatically", "ip", c.ip, "until", until, "offenses", offenses, "reason", c.reason)
		banned = append(banned, c.ip)
	}
	return banned
}

// banPayload is the body of PUT /bans:
//
//	{"ips": {"<ip>": <expires unix or 0>}, "now": <unix>,
//	 "bb": <bad-behaviour configuration>, "scn": <behaviour scenarios>,
//	 "ack": {"<ip>": "<hit id>"}, "removed": ["<ip>", ...]}
//
// "ips" is always the full list. With "removed" (the entries of the previous push that
// are gone) the gateway deletes just those; without it, it sweeps its whole store.
type banPayload struct {
	IPs     map[string]int64   `json:"ips"`
	Now     int64              `json:"now,omitempty"`
	BB      badBehaviourConfig `json:"bb"`
	Scn     any                `json:"scn,omitempty"`
	Ack     map[string]string  `json:"ack"`
	Removed *[]string          `json:"removed,omitempty"`
}

// Push sends the active ban list to the gateway now, changed or not.
// Gateway-local bad-behaviour bans that are not acknowledged yet survive the push.
func (s *Service) Push(ctx context.Context, now time.Time) error {
	_, err := s.sync(ctx, now, true)
	return err
}

// sync pushes the ban list when it changed since the last successful push, after
// Trigger, after the gateway restarted and at least every FullSyncEvery; otherwise
// (unless always) it does nothing. Unchanged lists are not pushed every round: each
// push writes the list into the gateway's shared memory, which every request reads.
// Reports whether a push was made.
//
// The stream ban file (SnapshotDir) is written first, from the same list, whether or not
// a push is due or succeeds: streams do not depend on the gateway's status port.
func (s *Service) sync(ctx context.Context, now time.Time, always bool) (bool, error) {
	if s.PushURL == "" && s.SnapshotDir == "" {
		return false, nil
	}
	list, omitted, err := s.activeCapped(ctx, now)
	if err != nil {
		return false, err
	}
	if err := s.updateSnapshot(list, now, false); err != nil {
		slog.Warn("stream ban list not written", "dir", s.SnapshotDir, "err", err)
	}
	if s.PushURL == "" {
		return false, nil
	}
	set := Load(ctx, s.Store)
	p := banPayload{IPs: map[string]int64{}, BB: gatewayConfig(set)}
	if s.Scenarios != nil {
		p.Scn = s.Scenarios.GatewayConfig(ctx, set)
	}
	s.tracker.NoteOmitted(now, omitted, MaxBanEntries)
	for _, b := range list {
		var exp int64
		if b.ExpiresAt != nil {
			exp = b.ExpiresAt.Unix()
		}
		p.IPs[GatewayKey(b.IP)] = exp
	}
	s.mu.Lock()
	p.Ack = make(map[string]string, len(s.acks))
	for ip, id := range s.acks {
		p.Ack[ip] = id
	}
	hash := PayloadHash(p)
	full := s.lastKeys == nil || s.resync || now.Sub(s.lastFull) >= FullSyncEvery
	due := always || s.forced || full || hash != s.lastHash
	if due && !full {
		removed := []string{}
		for ip := range s.lastKeys {
			if _, ok := p.IPs[ip]; !ok {
				removed = append(removed, ip)
			}
		}
		sort.Strings(removed)
		p.Removed = &removed
	}
	s.forced = false
	s.mu.Unlock()
	if !due {
		return false, nil
	}
	p.Now = now.Unix()
	body, _ := json.Marshal(p)
	err = s.send(ctx, body, len(p.IPs))
	s.tracker.Record(now, len(body), len(p.IPs), err)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		// the gateway may hold part of it (e.g. timed out after applying): sweep next time
		s.resync = true
		return true, err
	}
	if s.SeedFile != "" && hash != s.lastHash {
		if err := writeSeed(s.SeedFile, p.IPs, now); err != nil {
			slog.Warn("ban list seed file not written", "path", s.SeedFile, "err", err)
		}
	}
	s.lastKeys, s.lastHash = p.IPs, hash
	if full {
		s.lastFull, s.resync = now, false
	}
	for ip, id := range p.Ack {
		if s.acks[ip] == id {
			delete(s.acks, ip)
		}
	}
	return true, nil
}

// writeSeed replaces the seed file with the ban list ({"ips": {...}, "written": unix}),
// written to a temporary file first so the gateway never reads half a list.
func writeSeed(path string, ips map[string]int64, now time.Time) error {
	b, err := json.Marshal(struct {
		IPs     map[string]int64 `json:"ips"`
		Written int64            `json:"written"`
	}{ips, now.Unix()})
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// capBans keeps at most limit bans for the gateway: manual bans first, then the newest
// (list is ordered newest first, as Store.ActiveBans returns it). Returns how many were
// left out.
func capBans(list []store.IPBan, limit int) ([]store.IPBan, int) {
	if len(list) <= limit {
		return list, 0
	}
	out := make([]store.IPBan, 0, limit)
	for _, manual := range []bool{true, false} {
		for _, b := range list {
			if len(out) == limit {
				break
			}
			if (b.Source == "manual") == manual {
				out = append(out, b)
			}
		}
	}
	return out, len(list) - len(out)
}

func (s *Service) send(ctx context.Context, body []byte, entries int) error {
	if len(body) > MaxPushBytes {
		return fmt.Errorf("ban list too large for the gateway: %d bans take %d bytes, the limit is %d bytes", entries, len(body), MaxPushBytes)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, s.PushURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set(StatusKeyHeader, s.StatusKey)
	return PutJSON(req, s.client())
}

// noteEpoch remembers the gateway's shared-memory epoch (reported with the pending
// bad-behaviour bans). When it changes, the gateway restarted with an empty ban store
// and the next round pushes the full list.
func (s *Service) noteEpoch(epoch string) {
	if epoch == "" {
		return
	}
	s.mu.Lock()
	restarted := s.epoch != "" && s.epoch != epoch
	if restarted {
		s.resync = true
	}
	s.epoch = epoch
	s.mu.Unlock()
	if restarted && s.OnGatewayRestart != nil {
		s.OnGatewayRestart()
	}
}

func (s *Service) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	return &http.Client{Timeout: 3 * time.Second}
}

// banUntil returns when the automatic ban for the given offense ends; nil = permanent.
// The first ban lasts DurationS and doubles with each repeat offense up to MaxDurationS.
func banUntil(set Settings, offenses int, now time.Time) *time.Time {
	return banUntilFrom(set, set.DurationS, offenses, now)
}

// banUntilFrom is banUntil with a first ban of baseS seconds (a behaviour scenario's own
// duration); repeat offenses double it up to MaxDurationS, PermanentAfter applies.
func banUntilFrom(set Settings, baseS, offenses int, now time.Time) *time.Time {
	if set.PermanentAfter > 0 && offenses >= set.PermanentAfter {
		return nil
	}
	limit := time.Duration(set.MaxDurationS) * time.Second
	if limit <= 0 || limit > maxDuration {
		limit = maxDuration
	}
	d := time.Duration(baseS) * time.Second
	for i := 1; i < offenses && d < limit; i++ {
		d *= 2
	}
	if d > limit {
		d = limit
	}
	exp := now.Add(d).UTC().Truncate(time.Second)
	return &exp
}
