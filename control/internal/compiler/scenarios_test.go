package compiler

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"corvus/control/internal/store"
)

// Behaviour scenarios (ADR-007): both shared dicts, the status endpoint and $corvus_scnx
// in every server block that runs the gateway's rewrite or log phase (nginx refuses a
// configuration whose Lua writes a variable no server declares, and a server without
// the set would read the value of another request's server).
func TestRenderScenarios(t *testing.T) {
	c, st := renderPagesEnv(t)
	ctx := context.Background()
	h := &store.ProxyHost{Domains: []string{"app.example.com"}, ForwardScheme: "http", ForwardHost: "app", ForwardPort: 80, Enabled: true}
	if err := st.SaveProxyHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	rd := &store.RedirectionHost{Domains: []string{"old.example.com"}, ForwardScheme: "https", ForwardDomain: "a.example.com", HTTPCode: 301, Enabled: true}
	if err := st.SaveRedirectionHost(ctx, rd); err != nil {
		t.Fatal(err)
	}
	render := func(mb int) (main, host, redirect string) {
		t.Helper()
		c.P.ScenarioDictMB = mb
		dir := filepath.Join(t.TempDir(), "v")
		if err := c.Render(ctx, st, dir); err != nil {
			t.Fatal(err)
		}
		return readFile(t, filepath.Join(dir, "nginx.conf")), readFile(t, filepath.Join(dir, "hosts", "1.conf")),
			readFile(t, filepath.Join(dir, "hosts", "redirect-1.conf"))
	}
	main, host, redirect := render(0)
	for _, w := range []string{
		"lua_shared_dict corvus_scn 16m;",
		"lua_shared_dict corvus_scn_sim 2m;",
		"location = /scenarios {",
		`content_by_lua_block { require("corvus.rules").scenarios() }`,
	} {
		if !strings.Contains(main, w) {
			t.Errorf("nginx.conf: missing %q", w)
		}
	}
	// the status and the default server both declare it
	if n := strings.Count(main, `set $corvus_scnx "";`); n != 2 {
		t.Errorf("nginx.conf: $corvus_scnx set in %d servers, want 2 (status, default)", n)
	}
	for name, conf := range map[string]string{"host": host, "redirect": redirect} {
		if strings.Count(conf, `set $corvus_scnx "";`) != 1 {
			t.Errorf("%s: $corvus_scnx not set once:\n%s", name, conf)
		}
	}
	// every server block that sets $corvus_exc also sets $corvus_scnx
	for name, conf := range map[string]string{"nginx.conf": main, "host": host, "redirect": redirect} {
		if a, b := strings.Count(conf, `set $corvus_exc "";`), strings.Count(conf, `set $corvus_scnx "";`); a != b {
			t.Errorf("%s: $corvus_exc set %d times, $corvus_scnx %d times", name, a, b)
		}
	}
	main, _, _ = render(64)
	if !regexp.MustCompile(`lua_shared_dict corvus_scn 64m;`).MatchString(main) {
		t.Error("CORVUS_SCENARIO_DICT_MB=64 not rendered")
	}
	main, _, _ = render(4096)
	if !strings.Contains(main, "lua_shared_dict corvus_scn 16m;") {
		t.Error("an out-of-range size must render the default")
	}
}

func TestScenarioDictSize(t *testing.T) {
	for raw, want := range map[string]int{"": 16, " 8 ": 8, "256": 256, "32": 32} {
		if n, err := ScenarioDictSize(raw); err != nil || n != want {
			t.Errorf("%q: %d %v, want %d", raw, n, err, want)
		}
	}
	for _, raw := range []string{"7", "257", "16m", "-1", "abc", "1.5"} {
		n, err := ScenarioDictSize(raw)
		if err == nil || n != DefaultScenarioDictMB {
			t.Errorf("%q: %d %v, want the default with an error", raw, n, err)
		}
		if err != nil && !strings.Contains(err.Error(), "CORVUS_SCENARIO_DICT_MB") {
			t.Errorf("%q: the error must name the variable: %v", raw, err)
		}
	}
}
