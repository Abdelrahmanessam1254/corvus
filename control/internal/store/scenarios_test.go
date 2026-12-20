package store

import (
	"context"
	"testing"
	"time"
)

// Behaviour scenarios (migration 0045): the scenario of an automatic ban round-trips and
// is cleared by a later ban without one; the daily counts add up and are pruned.
func TestScenarioBansAndStats(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	scn := "corvus/sensitive-files"
	exp := time.Now().Add(time.Hour)
	b := &IPBan{IP: "203.0.113.7", Reason: "sensitive files", Source: "auto", Offenses: 1, ExpiresAt: &exp, Scenario: &scn}
	if err := s.UpsertBan(ctx, b); err != nil {
		t.Fatal(err)
	}
	got, err := s.BanByIP(ctx, "203.0.113.7")
	if err != nil || got.Scenario == nil || *got.Scenario != scn {
		t.Fatalf("scenario not stored: %+v %v", got, err)
	}
	list, err := s.ActiveBans(ctx, time.Now())
	if err != nil || len(list) != 1 || list[0].Scenario == nil || *list[0].Scenario != scn {
		t.Fatalf("active bans: %+v %v", list, err)
	}
	// a manual ban of the same address: no scenario any more
	m := &IPBan{IP: "203.0.113.7", Reason: "manual", Source: "manual", Offenses: 2}
	if err := s.UpsertBan(ctx, m); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.BanByIP(ctx, "203.0.113.7"); got.Scenario != nil {
		t.Fatalf("scenario kept on a manual ban: %v", *got.Scenario)
	}
	// a ban without a scenario
	if err := s.UpsertBan(ctx, &IPBan{IP: "203.0.113.8", Reason: "bad behaviour", Source: "auto", Offenses: 1}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.BanByIP(ctx, "203.0.113.8"); got.Scenario != nil {
		t.Fatal("scenario on a ban without one")
	}

	for _, c := range []struct {
		day, scn, mode string
		n              int64
	}{
		{"2026-11-01", "corvus/http-probing", "sim", 3},
		{"2026-12-19", "corvus/http-probing", "sim", 2},
		{"2026-12-19", "corvus/http-probing", "sim", 5},
		{"2026-12-19", "corvus/http-probing", "on", 1},
		{"2026-12-20", "corvus/sensitive-files", "sim", 4},
		{"2026-12-20", "corvus/sensitive-files", "sim", 0},
	} {
		if err := s.AddScenarioStats(ctx, c.day, c.scn, c.mode, c.n); err != nil {
			t.Fatal(err)
		}
	}
	st, err := s.ScenarioStats(ctx, "2026-12-01")
	if err != nil {
		t.Fatal(err)
	}
	want := []ScenarioStat{
		{"2026-12-19", "corvus/http-probing", "on", 1},
		{"2026-12-19", "corvus/http-probing", "sim", 7},
		{"2026-12-20", "corvus/sensitive-files", "sim", 4},
	}
	if len(st) != len(want) {
		t.Fatalf("stats: %+v", st)
	}
	for i := range want {
		if st[i] != want[i] {
			t.Errorf("stats[%d] = %+v, want %+v", i, st[i], want[i])
		}
	}
	if err := s.PruneScenarioStats(ctx, "2026-12-19"); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.ScenarioStats(ctx, "2000-01-01"); len(st) != 3 {
		t.Fatalf("pruned: %+v", st)
	}
	if ScenarioDay(time.Date(2026, 12, 19, 23, 30, 0, 0, time.FixedZone("x", -3600))) != "2026-12-20" {
		t.Error("ScenarioDay is the UTC day")
	}
}
