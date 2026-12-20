package autoban

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeScenarios stands in for package scenario (which imports this one).
type fakeScenarios struct {
	mode     map[string]string // id → off | simulate | on
	duration int
	cfg      any
	enforced []Hit
}

func (f *fakeScenarios) GatewayConfig(_ context.Context, set Settings) any {
	if f.cfg != nil {
		return f.cfg
	}
	return map[string]any{"v": 1, "enabled": set.Enabled}
}

func (f *fakeScenarios) Policy(_ context.Context, id string) (bool, int) {
	return f.mode[id] == "on", f.duration
}

func (f *fakeScenarios) Enforced(_ context.Context, h Hit, _ time.Time) {
	f.enforced = append(f.enforced, h)
}

func scnHit(ip, scn string) Hit {
	return Hit{ID: "h-" + ip, IP: ip, Host: "example.com", WindowS: 30, T: time.Now().Unix(), Scenario: scn, N: 15,
		Paths: []string{"404 /wp-admin/", "404 /.env"}, Decision: "ban", Counts: map[string]int64{}}
}

// A scenario's gateway hit bans while its mode is on and automatic bans are on;
// otherwise it is only acknowledged (the gateway's local ban lapses with the next push).
func TestRecordScenarioHits(t *testing.T) {
	s, _, st := setup(t)
	ctx := context.Background()
	now := time.Now()
	f := &fakeScenarios{mode: map[string]string{"corvus/http-probing": "on", "corvus/sensitive-files": "simulate"}, duration: 900}
	set := DefaultSettings()
	set.BadBehaviour = false // scenario bans do not need bad behaviour
	saveSettings(t, st, set)

	// without hooks (no scenario support wired): acknowledged only
	if got := s.RecordHits(ctx, now, []Hit{scnHit("203.0.113.1", "corvus/http-probing")}); len(got) != 0 {
		t.Fatalf("no hooks: banned %v", got)
	}
	s.Scenarios = f
	got := s.RecordHits(ctx, now, []Hit{
		scnHit("203.0.113.1", "corvus/http-probing"),
		scnHit("203.0.113.2", "corvus/sensitive-files"),
		scnHit("203.0.113.3", "corvus/unknown"),
		{ID: "bb-4", IP: "203.0.113.4", Host: "example.com", WindowS: 60, Counts: map[string]int64{"404": 10}},
	})
	if len(got) != 1 || got[0] != "203.0.113.1" {
		t.Fatalf("banned %v, want only the probing hit (mode on)", got)
	}
	for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"} {
		if s.acks[ip] == "" {
			t.Errorf("%s not acknowledged", ip)
		}
	}
	b, err := st.BanByIP(ctx, "203.0.113.1")
	if err != nil || b.Scenario == nil || *b.Scenario != "corvus/http-probing" || b.Source != "auto" {
		t.Fatalf("ban: %+v %v", b, err)
	}
	if b.Reason != "probing: 15 missing paths in 30s on example.com" {
		t.Errorf("reason %q", b.Reason)
	}
	if b.ExpiresAt == nil || b.ExpiresAt.Sub(now) < 899*time.Second || b.ExpiresAt.Sub(now) > 901*time.Second {
		t.Errorf("first ban lasts the scenario's duration: %v", b.ExpiresAt)
	}
	if len(f.enforced) != 1 || f.enforced[0].IP != "203.0.113.1" {
		t.Errorf("enforced: %+v", f.enforced)
	}
	audit, _ := st.ListAudit(ctx, 5)
	var detail map[string]any
	if len(audit) == 0 || audit[0].Action != "ban.auto" || json.Unmarshal(audit[0].Detail, &detail) != nil {
		t.Fatalf("audit: %+v", audit)
	}
	if detail["detector"] != "scenario" || detail["scenario"] != "corvus/http-probing" || detail["host"] != "example.com" {
		t.Errorf("audit detail: %v", detail)
	}
	if p, _ := detail["paths"].([]any); len(p) != 2 || p[0] != "404 /wp-admin/" {
		t.Errorf("audit paths: %v", detail["paths"])
	}

	// escalation: the scenario's duration is the base, doubled per offense
	if _, err := st.LiftBan(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	f.duration = 600
	s.RecordHits(ctx, now, []Hit{scnHit("203.0.113.1", "corvus/http-probing")})
	b, _ = st.BanByIP(ctx, "203.0.113.1")
	if b.Offenses != 2 || b.ExpiresAt == nil || b.ExpiresAt.Sub(now) < 1199*time.Second || b.ExpiresAt.Sub(now) > 1201*time.Second {
		t.Errorf("second offense: %d %v", b.Offenses, b.ExpiresAt)
	}
	// already banned: acknowledged, not banned again
	if got := s.RecordHits(ctx, now, []Hit{scnHit("203.0.113.1", "corvus/http-probing")}); len(got) != 0 {
		t.Errorf("banned twice: %v", got)
	}

	// automatic bans off: nothing bans
	set.Enabled = false
	saveSettings(t, st, set)
	if got := s.RecordHits(ctx, now, []Hit{scnHit("203.0.113.9", "corvus/http-probing")}); len(got) != 0 {
		t.Errorf("automatic bans off: banned %v", got)
	}
	// mode off
	set.Enabled = true
	saveSettings(t, st, set)
	f.mode["corvus/http-probing"] = "off"
	if got := s.RecordHits(ctx, now, []Hit{scnHit("203.0.113.10", "corvus/http-probing")}); len(got) != 0 {
		t.Errorf("mode off: banned %v", got)
	}
	// exempt networks
	f.mode["corvus/http-probing"] = "on"
	set.Exempt = []string{"198.51.100.0/24"}
	saveSettings(t, st, set)
	if got := s.RecordHits(ctx, now, []Hit{scnHit("198.51.100.7", "corvus/http-probing")}); len(got) != 0 {
		t.Errorf("exempt: banned %v", got)
	}
}

func TestScenarioReason(t *testing.T) {
	h := scnHit("x", "corvus/sensitive-files")
	h.N, h.WindowS = 3, 60
	h.Paths = []string{"404 /.env", "403 /.git/config", "200 /wp-config.php"}
	if got := h.ScenarioReason(); got != "sensitive files: 3 paths (dotfile, scanner) in 60s on example.com" {
		t.Errorf("reason %q", got)
	}
	h.Paths = nil
	h.Host = ""
	if got := h.ScenarioReason(); got != "sensitive files: 3 paths in 60s on ?" {
		t.Errorf("reason without paths %q", got)
	}
	h.Scenario = "corvus/next"
	if got := h.ScenarioReason(); got != "corvus/next: 3 in 60s on ?" {
		t.Errorf("unknown scenario reason %q", got)
	}
}

func TestBanUntilFrom(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	set := DefaultSettings()
	set.MaxDurationS = 7200
	for offenses, want := range map[int]time.Duration{1: 1000 * time.Second, 2: 2000 * time.Second, 3: 4000 * time.Second, 4: 7200 * time.Second} {
		if got := banUntilFrom(set, 1000, offenses, now); got == nil || got.Sub(now) != want {
			t.Errorf("offense %d: %v, want %v", offenses, got, want)
		}
	}
	set.PermanentAfter = 3
	if banUntilFrom(set, 1000, 3, now) != nil {
		t.Error("PermanentAfter applies to scenario bans")
	}
	if got := banUntil(set, 1, now); got.Sub(now) != time.Duration(set.DurationS)*time.Second {
		t.Error("banUntil keeps DurationS")
	}
}

// The scenario settings ride along with the ban list; a change is pushed.
func TestPushCarriesScenarioConfig(t *testing.T) {
	s, _, _ := setup(t)
	ctx := context.Background()
	g := &fakeGateway{epoch: "e1"}
	gw := httptest.NewServer(g)
	defer gw.Close()
	s.PushURL = gw.URL + "/bans"
	now := time.Now()
	if _, err := s.sync(ctx, now, false); err != nil {
		t.Fatal(err)
	}
	if _, has := g.last()["scn"]; has {
		t.Fatalf("no hooks: no scn: %v", g.last())
	}
	f := &fakeScenarios{cfg: map[string]any{"v": 1, "s": []any{"a"}}}
	s.Scenarios = f
	if ok, err := s.sync(ctx, now.Add(time.Second), false); !ok || err != nil {
		t.Fatalf("new scenario settings not pushed: %v %v", ok, err)
	}
	if scn, _ := g.last()["scn"].(map[string]any); scn == nil || scn["v"] != float64(1) {
		t.Fatalf("scn: %v", g.last())
	}
	if ok, _ := s.sync(ctx, now.Add(2*time.Second), false); ok {
		t.Fatal("unchanged settings pushed again")
	}
	f.cfg = map[string]any{"v": 1, "s": []any{"b"}}
	if ok, _ := s.sync(ctx, now.Add(3*time.Second), false); !ok {
		t.Fatal("changed scenario settings not pushed")
	}
	if scn, _ := g.last()["scn"].(map[string]any); scn == nil || !strings.Contains(fmtJSON(scn), `"s":["b"]`) {
		t.Errorf("scn: %v", g.last())
	}
}

func fmtJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
