package autoban

// Bad-behaviour bans: the gateway counts error responses per client IP and proxy host
// (Lua log phase, corvus/rules.lua) and bans an IP in its shared memory as soon as the
// threshold is reached. It keeps a pending record of each such ban; corvus-control
// polls them from the loopback status server every round, records them in the store
// with the normal escalation and acknowledges them with the next ban-list push. Until
// acknowledged, a gateway-local ban survives authoritative pushes; unacknowledged
// records expire with the local ban.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"corvus/control/internal/detections"
	"corvus/control/internal/store"
)

// Hit is a gateway-local bad-behaviour or behaviour scenario ban waiting to be recorded.
type Hit struct {
	ID      string           `json:"id"`
	IP      string           `json:"ip"`
	Host    string           `json:"host"`
	Counts  map[string]int64 `json:"counts"` // status code → responses in the window
	WindowS int              `json:"window"`
	T       int64            `json:"t"` // unix time of the ban

	// A behaviour scenario's ban (corvus/scenario.lua, ADR-007): its id
	// ("corvus/http-probing"; empty for bad behaviour), the distinct values counted, up
	// to 5 samples ("<status> <path>", no query string) and the decision ("ban").
	Scenario string   `json:"scn,omitempty"`
	N        int      `json:"n,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	Decision string   `json:"dec,omitempty"`
}

// ScenarioHooks connect the behaviour scenarios (package scenario) to the ban list.
type ScenarioHooks interface {
	// GatewayConfig is "scn" of PUT /bans for the automatic-ban settings set (nil:
	// none, the gateway counts nothing).
	GatewayConfig(ctx context.Context, set Settings) any
	// Policy reports whether a hit of scenario id bans (its mode is on) and the first
	// ban duration of its bans.
	Policy(ctx context.Context, id string) (on bool, durationS int)
	// Enforced is called for every hit that banned.
	Enforced(ctx context.Context, h Hit, now time.Time)
}

// ScenarioReason renders the ban reason of a scenario hit, e.g.
// "probing: 15 missing paths in 30s on example.com".
func (h Hit) ScenarioReason() string {
	host := h.Host
	if host == "" {
		host = "?"
	}
	switch h.Scenario {
	case "corvus/http-probing":
		return fmt.Sprintf("probing: %d missing paths in %ds on %s", h.N, h.WindowS, host)
	case "corvus/sensitive-files":
		cats := ""
		if c := pathCategories(h.Paths); len(c) > 0 {
			cats = " (" + strings.Join(c, ", ") + ")"
		}
		return fmt.Sprintf("sensitive files: %d paths%s in %ds on %s", h.N, cats, h.WindowS, host)
	}
	return fmt.Sprintf("%s: %d in %ds on %s", h.Scenario, h.N, h.WindowS, host)
}

// attackPatterns are the gateway's attack-pattern map (detections), compiled once.
var attackPatterns = sync.OnceValue(func() []struct {
	cat string
	re  *regexp.Regexp
} {
	var out []struct {
		cat string
		re  *regexp.Regexp
	}
	for _, p := range detections.ExploitPatterns() {
		if re, err := regexp.Compile("(?i)" + p.PCRE); err == nil {
			out = append(out, struct {
				cat string
				re  *regexp.Regexp
			}{p.Category, re})
		}
	}
	return out
})

// pathCategories are the attack-pattern categories of sample paths ("<status> <path>"),
// sorted: the first pattern that matches a path names it, as in the gateway's map.
func pathCategories(paths []string) []string {
	seen := map[string]bool{}
	for _, s := range paths {
		_, path, _ := strings.Cut(s, " ")
		for _, p := range attackPatterns() {
			if p.re.MatchString(path) {
				seen[p.cat] = true
				break
			}
		}
	}
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// Reason renders the ban reason, e.g. "bad behaviour: 12×404 on example.com in 60s".
func (h Hit) Reason() string {
	type kv struct {
		code string
		n    int64
	}
	var parts []kv
	for c, n := range h.Counts {
		if n > 0 {
			parts = append(parts, kv{c, n})
		}
	}
	sort.Slice(parts, func(i, j int) bool {
		if parts[i].n != parts[j].n {
			return parts[i].n > parts[j].n
		}
		return parts[i].code < parts[j].code
	})
	strs := make([]string, len(parts))
	for i, p := range parts {
		strs[i] = fmt.Sprintf("%d×%s", p.n, p.code)
	}
	counts := strings.Join(strs, ", ")
	if counts == "" {
		counts = "error responses"
	}
	host := h.Host
	if host == "" {
		host = "?"
	}
	return fmt.Sprintf("bad behaviour: %s on %s in %ds", counts, host, h.WindowS)
}

// Pull fetches the gateway's pending bad-behaviour bans (and notes the gateway's
// epoch, see noteEpoch).
func (s *Service) Pull(ctx context.Context) ([]Hit, error) {
	if s.HitsURL == "" {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.HitsURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(StatusKeyHeader, s.StatusKey)
	resp, err := s.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("gateway answered %d", resp.StatusCode)
	}
	var out struct {
		Hits  []Hit  `json:"hits"`
		Epoch string `json:"epoch"` // changes when the gateway's shared memory is new
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 8<<20)).Decode(&out); err != nil {
		return nil, err
	}
	s.noteEpoch(out.Epoch)
	return out.Hits, nil
}

// RecordHits stores gateway-reported bad-behaviour bans (source "auto", normal
// escalation) and queues their acknowledgement for the next push. Hits that are not
// recorded (disabled, exempt, already banned, invalid) are acknowledged too, so the
// gateway drops its local ban with the next authoritative list. Hits that could not be
// stored are not acknowledged and come back next round. Returns the IPs banned.
func (s *Service) RecordHits(ctx context.Context, now time.Time, hits []Hit) []string {
	set := Load(ctx, s.Store)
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
	} else {
		return nil // store unavailable: retry next round
	}
	ack := func(h Hit) {
		s.mu.Lock()
		if s.acks == nil {
			s.acks = map[string]string{}
		}
		s.acks[h.IP] = h.ID
		s.mu.Unlock()
	}
	var banned []string
	for _, h := range hits {
		// h.IP: the gateway's key (IPv4 address or IPv6 /64), also used for the ack
		key := parseHitKey(h.IP)
		if key == "" || h.ID == "" {
			if h.IP != "" {
				ack(h)
			}
			continue
		}
		// a behaviour scenario's hit bans while its mode is on (and automatic bans are);
		// bad behaviour's while it is switched on
		allowed, base := set.BadBehaviour, set.DurationS
		if h.Scenario != "" {
			allowed = false
			if s.Scenarios != nil {
				allowed, base = s.Scenarios.Policy(ctx, h.Scenario)
			}
		}
		if !set.Enabled || !allowed || active[key] || exemptKey(key, nets) {
			ack(h)
			continue
		}
		offenses := 1
		if old, err := s.Store.BanByIP(ctx, key); err == nil {
			offenses = old.Offenses + 1
		}
		reason := h.Reason()
		detail := map[string]any{"detector": "bad_behaviour", "host": h.Host}
		b := &store.IPBan{IP: key, Source: "auto", Offenses: offenses, ExpiresAt: banUntilFrom(set, base, offenses, now)}
		if h.Scenario != "" {
			reason = h.ScenarioReason()
			scn := h.Scenario
			b.Scenario = &scn
			paths := h.Paths
			if paths == nil {
				paths = []string{}
			}
			detail = map[string]any{"detector": "scenario", "scenario": h.Scenario, "host": h.Host, "paths": paths, "n": h.N}
		}
		b.Reason = reason
		if err := s.Store.UpsertBan(ctx, b); err != nil {
			slog.Error("automatic ban failed", "ip", key, "err", err, "scenario", h.Scenario)
			continue
		}
		active[key] = true
		ack(h)
		until := "permanent"
		if b.ExpiresAt != nil {
			until = b.ExpiresAt.Format(time.RFC3339)
		}
		detail["reason"], detail["until"], detail["offenses"] = reason, until, offenses
		_ = s.Store.Audit(ctx, nil, "ban.auto", key, detail, "")
		if h.Scenario != "" {
			slog.Warn("IP banned automatically", "ip", key, "until", until, "offenses", offenses, "reason", reason, "scenario", h.Scenario)
			s.Scenarios.Enforced(ctx, h, now)
		} else {
			slog.Warn("IP banned automatically", "ip", key, "until", until, "offenses", offenses, "reason", reason)
		}
		banned = append(banned, key)
	}
	return banned
}

// badBehaviourConfig is the bad-behaviour configuration pushed with the ban list ("bb"
// in PUT /bans). Switched off it is just {"enabled":false}; switched on it carries every
// field, the three numbers even when they are 0 (hence the pointers).
type badBehaviourConfig struct {
	Codes     []int    `json:"codes,omitempty"`
	Duration  *int     `json:"duration,omitempty"`
	Enabled   bool     `json:"enabled"`
	Exclude   []string `json:"exclude,omitempty"`
	Exempt    []string `json:"exempt,omitempty"`
	Threshold *int     `json:"threshold,omitempty"`
	Window    *int     `json:"window,omitempty"`
}

// gatewayConfig renders set for the gateway. Its Exclude holds Settings.BadBehaviourExclude
// as written: the gateway matches each domain against the host the request names, so an
// entry covers that domain (or, for "*.suffix", its subdomains) and not the other domains
// of the proxy host serving it.
func gatewayConfig(set Settings) badBehaviourConfig {
	if !set.Enabled || !set.BadBehaviour {
		return badBehaviourConfig{}
	}
	codes := set.BadBehaviourCodes
	if len(codes) == 0 {
		codes = DefaultBadBehaviourCodes
	}
	return badBehaviourConfig{
		Enabled:   true,
		Codes:     codes,
		Threshold: &set.BadBehaviourThreshold,
		Window:    &set.BadBehaviourWindowS,
		Duration:  &set.DurationS,
		// loopback is never banned (same as Evaluate)
		Exempt:  EncodeNets(append([]string{"127.0.0.0/8", "::1/128"}, set.Exempt...)),
		Exclude: gatewayExclude(set.BadBehaviourExclude),
	}
}

// gatewayExclude is the exclusion list sent to the gateway (already normalised by
// Validate); nil when there are none.
func gatewayExclude(entries []string) []string {
	if len(entries) == 0 {
		return nil
	}
	return entries
}

// EncodeNets renders CIDRs as "<hex network bytes>/<prefix>" for the gateway's IP matcher
// (same encoding as the security rules, see compiler/rules.go).
func EncodeNets(cidrs []string) []string {
	out := []string{}
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			continue
		}
		ones, _ := n.Mask.Size()
		ip := n.IP
		if v4 := ip.To4(); v4 != nil {
			ip = v4
			if ones > 32 {
				ones -= 96
			}
		}
		out = append(out, hex.EncodeToString(ip)+"/"+strconv.Itoa(ones))
	}
	return out
}
