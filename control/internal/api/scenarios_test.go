package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"corvus/control/internal/autoban"
	"corvus/control/internal/scenario"
	"corvus/control/internal/store"
)

// Behaviour scenarios: any role reads them, operators change and reset them, and every
// change is validated and audited.
func TestScenariosAPI(t *testing.T) {
	e := newFullEnv(t)
	e.s.AutoBan = &autoban.Service{Store: e.s.Store}
	e.h = e.s.Handler()
	viewer, operator := e.as("viewer"), e.as("operator")

	w, m := e.zsAs(viewer, "GET", "/api/scenarios", nil)
	if w.Code != 200 {
		t.Fatalf("viewer GET: %d %s", w.Code, w.Body)
	}
	list, _ := m["scenarios"].([]any)
	if len(list) != 2 {
		t.Fatalf("scenarios: %v", m["scenarios"])
	}
	for _, it := range list {
		sc := it.(map[string]any)
		set := sc["settings"].(map[string]any)
		if set["mode"] != "simulate" {
			t.Errorf("%v: default mode %v", sc["id"], set["mode"])
		}
		if sc["samples"] == nil {
			t.Errorf("%v: samples must be a list", sc["id"])
		}
	}
	if m["autoban_enabled"] != autoban.Load(context.Background(), e.s.Store).Enabled || m["last_poll"] != nil {
		t.Errorf("autoban_enabled/last_poll: %v %v", m["autoban_enabled"], m["last_poll"])
	}
	lim := objOf(t, m, "limits")
	if fmt.Sprint(lim["threshold"]) != "[2 500]" || fmt.Sprint(lim["window_s"]) != "[10 3600]" {
		t.Errorf("limits: %v", lim)
	}

	if w, _ := e.zsAs(viewer, "PUT", "/api/scenarios/http-probing", map[string]any{"mode": "on"}); w.Code != 403 {
		t.Fatalf("viewer PUT: %d", w.Code)
	}
	if w, _ := e.zsAs(operator, "PUT", "/api/scenarios/nope", map[string]any{"mode": "on"}); w.Code != 404 {
		t.Fatalf("unknown name: %d", w.Code)
	}
	if w, _ := e.zsAs(operator, "POST", "/api/scenarios/nope/reset", nil); w.Code != 404 {
		t.Fatalf("unknown reset: %d", w.Code)
	}
	for _, c := range []struct {
		body  map[string]any
		field string
	}{
		{map[string]any{"mode": "maybe"}, "mode"},
		{map[string]any{"threshold": 1}, "threshold"},
		{map[string]any{"threshold": 501}, "threshold"},
		{map[string]any{"window_s": 9}, "window_s"},
		{map[string]any{"duration_s": 59}, "duration_s"},
		{map[string]any{"duration_s": 2592001}, "duration_s"},
	} {
		w, m := e.zsAs(operator, "PUT", "/api/scenarios/http-probing", c.body)
		if w.Code != 422 || zsField(m) != c.field {
			t.Errorf("%v: %d field %q", c.body, w.Code, zsField(m))
		}
	}
	if w, _ := e.zsAs(operator, "PUT", "/api/scenarios/http-probing", "{"); w.Code != 400 {
		t.Errorf("bad JSON: %d", w.Code)
	}

	w, m = e.zsAs(operator, "PUT", "/api/scenarios/http-probing", map[string]any{"mode": "on", "threshold": 20})
	if w.Code != 200 || m["mode"] != "on" || m["threshold"] != float64(20) || m["window_s"] != float64(30) {
		t.Fatalf("operator PUT: %d %v", w.Code, m)
	}
	eff, _ := scenario.Load(context.Background(), e.s.Store).Effective("corvus/http-probing")
	if eff.Mode != "on" || eff.Threshold != 20 || eff.DurationS != 900 {
		t.Fatalf("not saved: %+v", eff)
	}
	_, m = e.zsAs(viewer, "GET", "/api/scenarios", nil)
	got := m["scenarios"].([]any)[0].(map[string]any)["settings"].(map[string]any)
	if got["mode"] != "on" || got["threshold"] != float64(20) {
		t.Errorf("GET after PUT: %v", got)
	}

	w, m = e.zsAs(operator, "POST", "/api/scenarios/http-probing/reset", nil)
	if w.Code != 200 || m["mode"] != "simulate" || m["threshold"] != float64(15) {
		t.Fatalf("reset: %d %v", w.Code, m)
	}
	if auditCount(t, e.s, "scenario.update") != 1 || auditCount(t, e.s, "scenario.reset") != 1 {
		t.Errorf("audit: %v", auditActions(t, e.testEnv))
	}
}

// The scenario of an automatic ban shows in the ban list.
func TestBansListScenario(t *testing.T) {
	e := newFullEnv(t)
	ctx := context.Background()
	scn := "corvus/sensitive-files"
	exp := time.Now().Add(time.Hour)
	if err := e.s.Store.UpsertBan(ctx, &store.IPBan{IP: "203.0.113.9", Reason: "sensitive files", Source: "auto", Offenses: 1, ExpiresAt: &exp, Scenario: &scn}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Store.UpsertBan(ctx, &store.IPBan{IP: "203.0.113.10", Reason: "manual", Source: "manual", Offenses: 1}); err != nil {
		t.Fatal(err)
	}
	seen := map[string]any{}
	for _, b := range e.zsList("/api/bans") {
		seen[b["ip"].(string)] = b["scenario"]
	}
	if seen["203.0.113.9"] != scn || seen["203.0.113.10"] != nil {
		t.Fatalf("scenario field: %v", seen)
	}
}

// With a poller, the console sees counts and samples, and /metrics the scenario families.
func TestScenariosStatsAndMetrics(t *testing.T) {
	e := newFullEnv(t)
	t.Cleanup(func() { tokenTouched.Range(func(k, _ any) bool { tokenTouched.Delete(k); return true }) })
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"epoch":"e1","n":{"p":{"sim":4,"drop":2}},"err":{"f":1},"evict":{"corvus_scn":3,"corvus_scn_sim":0},
			"samples":[{"k":"p","scn":"corvus/http-probing","ip":"203.0.113.7","host":"example.com","n":15,"window":30,"t":1797768000,"paths":["404 /wp-admin/"],"m":"sim"}]}`)
	}))
	defer gw.Close()
	p := &scenario.Poller{Store: e.s.Store, URL: gw.URL, StatusKey: "k"}
	if err := p.Poll(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	e.s.Scenarios = p
	e.h = e.s.Handler()

	m := e.must(200, "GET", "/api/scenarios", nil)
	if m["last_poll"] == nil {
		t.Error("last_poll missing")
	}
	probing := m["scenarios"].([]any)[0].(map[string]any)
	stats := probing["stats"].(map[string]any)
	if stats["sim_24h"] != float64(4) || stats["dropped_24h"] != float64(2) {
		t.Errorf("stats: %v", stats)
	}
	if s := probing["samples"].([]any); len(s) != 1 || s[0].(map[string]any)["key"] != "203.0.113.7" {
		t.Errorf("samples: %v", s)
	}
	if objOf(t, m, "evictions")["corvus_scn"] != float64(3) {
		t.Errorf("evictions: %v", m["evictions"])
	}
	if m["evictions_24h"] != float64(3) || m["dropped_24h"] != float64(2) || m["errors_24h"] != float64(1) {
		t.Errorf("24 h pressure: %v %v %v", m["evictions_24h"], m["dropped_24h"], m["errors_24h"])
	}

	tok, _ := e.createToken("prom", "viewer", 0)
	w, _ := e.do("GET", "/metrics", nil, withBearer(tok))
	types, samples := parseProm(t, w.Body.String())
	for _, f := range []string{"corvus_scenario_hits_total", "corvus_scenario_dropped_total", "corvus_scenario_errors_total", "corvus_scenario_dict_evictions_total"} {
		if types[f] != "counter" {
			t.Errorf("%s type %q", f, types[f])
		}
	}
	want := map[string]bool{}
	for _, s := range samples {
		switch {
		case s.name == "corvus_scenario_hits_total" && s.labels["scenario"] == "corvus/http-probing" && s.labels["mode"] == "sim":
			want["hits"] = s.value == "4"
		case s.name == "corvus_scenario_dropped_total" && s.labels["scenario"] == "corvus/http-probing":
			want["drop"] = s.value == "2"
		case s.name == "corvus_scenario_errors_total" && s.labels["scenario"] == "corvus/sensitive-files":
			want["err"] = s.value == "1"
		case s.name == "corvus_scenario_dict_evictions_total" && s.labels["dict"] == "corvus_scn":
			want["evict"] = s.value == "3"
		}
	}
	if !want["hits"] || !want["drop"] || !want["err"] || !want["evict"] {
		t.Errorf("samples %v:\n%s", want, grepLines(w.Body.String(), "corvus_scenario"))
	}
}
