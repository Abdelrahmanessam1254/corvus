package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"corvus/control/internal/autoban"
	"corvus/control/internal/store"
)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "corvus.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestBuiltins(t *testing.T) {
	seen := map[string]bool{}
	for _, d := range Builtins {
		if seen[d.ID] || seen[d.Key] || d.ExceptionID != "scenario:"+d.Name || !strings.HasSuffix(d.ID, "/"+d.Name) {
			t.Errorf("definition %+v", d)
		}
		seen[d.ID], seen[d.Key] = true, true
		if Validate(Effective{ID: d.ID, Mode: ModeSimulate, Threshold: d.Defaults.Threshold, WindowS: d.Defaults.WindowS, DurationS: d.Defaults.DurationS}) != nil {
			t.Errorf("%s: defaults outside the limits", d.ID)
		}
	}
	if _, ok := Lookup("corvus/nope"); ok {
		t.Error("unknown id found")
	}
	if _, ok := byKey("z"); ok {
		t.Error("unknown key found")
	}
}

func TestSettings(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	s := Load(ctx, st)
	for _, e := range s.All() {
		if e.Mode != ModeSimulate {
			t.Errorf("%s starts in %s, want simulate", e.ID, e.Mode)
		}
	}
	p, _ := s.Effective("corvus/http-probing")
	if p.Threshold != 15 || p.WindowS != 30 || p.DurationS != 900 {
		t.Errorf("probing defaults %+v", p)
	}
	f, _ := s.Effective("corvus/sensitive-files")
	if f.Threshold != 3 || f.WindowS != 60 || f.DurationS != 14400 {
		t.Errorf("sensitive files defaults %+v", f)
	}
	if _, ok := s.Effective("corvus/nope"); ok {
		t.Error("unknown scenario has settings")
	}

	// change, store, read back; a value equal to the default is stored as the default
	s.Set(Effective{ID: "corvus/http-probing", Mode: ModeOn, Threshold: 20, WindowS: 30, DurationS: 1800})
	s.Set(Effective{ID: "corvus/nope", Mode: ModeOn})
	s.Overrides["corvus/from-a-newer-version"] = Override{Mode: ModeOn, Threshold: 9}
	if err := Save(ctx, st, s); err != nil {
		t.Fatal(err)
	}
	s = Load(ctx, st)
	if o := s.Overrides["corvus/http-probing"]; o != (Override{Mode: ModeOn, Threshold: 20, DurationS: 1800}) {
		t.Errorf("stored override %+v", o)
	}
	if _, ok := s.Overrides["corvus/from-a-newer-version"]; !ok {
		t.Error("an unknown id must survive (downgrade and upgrade again)")
	}
	if _, ok := s.Overrides["corvus/nope"]; ok {
		t.Error("Set stored an unknown id")
	}
	e, _ := s.Effective("corvus/http-probing")
	if e != (Effective{ID: "corvus/http-probing", Mode: ModeOn, Threshold: 20, WindowS: 30, DurationS: 1800}) {
		t.Errorf("effective %+v", e)
	}
	// back to the defaults: no override left
	s.Set(Effective{ID: "corvus/http-probing", Mode: ModeSimulate, Threshold: 15, WindowS: 30, DurationS: 900})
	if _, ok := s.Overrides["corvus/http-probing"]; ok {
		t.Error("defaults stored as an override")
	}
	s.Set(Effective{ID: "corvus/sensitive-files", Mode: ModeOff, Threshold: 3, WindowS: 60, DurationS: 14400})
	s.Reset("corvus/sensitive-files")
	if e, _ := s.Effective("corvus/sensitive-files"); e.Mode != ModeSimulate {
		t.Error("Reset keeps the mode")
	}
	// stored values outside the limits (another version's) fall back to the defaults
	s.Overrides["corvus/http-probing"] = Override{Mode: "loud", Threshold: 1, WindowS: 99999, DurationS: 5}
	if e, _ := s.Effective("corvus/http-probing"); e.Mode != ModeSimulate || e.Threshold != 15 || e.WindowS != 30 || e.DurationS != 900 {
		t.Errorf("invalid stored values: %+v", e)
	}
	// unreadable meta: defaults
	_ = st.SetMeta(ctx, "scenarios", "{nope")
	if s := Load(ctx, st); len(s.Overrides) != 0 {
		t.Error("unreadable settings")
	}
	_ = st.SetMeta(ctx, "scenarios", `{"overrides":null}`)
	if s := Load(ctx, st); s.Overrides == nil {
		t.Error("nil overrides")
	}
	if err := Save(ctx, st, Settings{}); err != nil {
		t.Fatal(err)
	}
}

func TestValidate(t *testing.T) {
	ok := Effective{ID: "corvus/http-probing", Mode: ModeOn, Threshold: 2, WindowS: 10, DurationS: 60}
	if err := Validate(ok); err != nil {
		t.Fatal(err)
	}
	ok.Threshold, ok.WindowS, ok.DurationS = 500, 3600, 2592000
	if err := Validate(ok); err != nil {
		t.Fatal(err)
	}
	for field, mut := range map[string]func(*Effective){
		"id":         func(e *Effective) { e.ID = "x" },
		"mode":       func(e *Effective) { e.Mode = "enforce" },
		"threshold":  func(e *Effective) { e.Threshold = 1 },
		"window_s":   func(e *Effective) { e.WindowS = 3601 },
		"duration_s": func(e *Effective) { e.DurationS = 59 },
	} {
		e := ok
		mut(&e)
		err := Validate(e)
		fe, isFE := err.(*FieldError)
		if !isFE || fe.Field != field || !strings.HasPrefix(fe.Error(), field+": ") {
			t.Errorf("%s: %v", field, err)
		}
	}
	for _, e := range []Effective{
		{ID: "corvus/http-probing", Mode: ModeOn, Threshold: 501, WindowS: 30, DurationS: 900},
		{ID: "corvus/http-probing", Mode: ModeOn, Threshold: 15, WindowS: 9, DurationS: 900},
		{ID: "corvus/http-probing", Mode: ModeOn, Threshold: 15, WindowS: 30, DurationS: 2592001},
	} {
		if Validate(e) == nil {
			t.Errorf("accepted %+v", e)
		}
	}
}

func TestGatewayConfig(t *testing.T) {
	s := Settings{Overrides: map[string]Override{}}
	s.Set(Effective{ID: "corvus/http-probing", Mode: ModeOn, Threshold: 20, WindowS: 40, DurationS: 1200})
	ab := autoban.DefaultSettings()
	ab.Exempt = []string{"10.0.0.0/8"}
	p := GatewayConfig(s, ab)
	raw, _ := json.Marshal(p)
	want := `{"v":1,"exempt":["7f000000/8","00000000000000000000000000000001/128","0a000000/8"],` +
		`"s":[{"k":"p","id":"corvus/http-probing","m":"on","t":20,"w":40,"d":1200,"b":300},` +
		`{"k":"f","id":"corvus/sensitive-files","m":"sim","t":3,"w":60,"d":14400,"b":14400}]}`
	if string(raw) != want {
		t.Errorf("payload\n got %s\nwant %s", raw, want)
	}
	// automatic bans off: on is sent as sim (D8)
	ab.Enabled = false
	if p := GatewayConfig(s, ab); p.S[0].M != "sim" || p.S[0].B != 1200 {
		t.Errorf("automatic bans off: %+v", p.S[0])
	}
	// off is not sent
	s.Set(Effective{ID: "corvus/sensitive-files", Mode: ModeOff, Threshold: 3, WindowS: 60, DurationS: 14400})
	if p := GatewayConfig(s, ab); len(p.S) != 1 || p.S[0].K != "p" {
		t.Errorf("off sent: %+v", p.S)
	}
	s.Set(Effective{ID: "corvus/http-probing", Mode: ModeOff, Threshold: 15, WindowS: 30, DurationS: 900})
	if raw, _ := json.Marshal(GatewayConfig(s, ab)); !strings.Contains(string(raw), `"s":[]`) {
		t.Errorf("everything off: %s", raw)
	}
}

// The hosts and paths left out of bad behaviour are left out of the scenarios too, sent
// whether bad behaviour is on or not.
func TestGatewayConfigExclude(t *testing.T) {
	s := Settings{Overrides: map[string]Override{}}
	ab := autoban.DefaultSettings()
	ab.BadBehaviour = false
	ab.BadBehaviourExclude = []string{"ha.example.com/api/", "*.internal.example"}
	p := GatewayConfig(s, ab)
	if len(p.Exclude) != 2 || p.Exclude[0] != "ha.example.com/api/" || p.Exclude[1] != "*.internal.example" {
		t.Errorf("exclude %+v", p.Exclude)
	}
	raw, _ := json.Marshal(p)
	if !strings.Contains(string(raw), `"exclude":["ha.example.com/api/","*.internal.example"]`) {
		t.Errorf("payload %s", raw)
	}
	// the payload keeps no reference to the settings
	ab.BadBehaviourExclude[0] = "x"
	if p.Exclude[0] != "ha.example.com/api/" {
		t.Error("exclude list shared with the settings")
	}
}

func TestHooks(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	h := Hooks{Store: st}
	if on, d := h.Policy(ctx, "corvus/http-probing"); on || d != 900 {
		t.Errorf("default policy: %v %d", on, d)
	}
	s := Load(ctx, st)
	s.Set(Effective{ID: "corvus/sensitive-files", Mode: ModeOn, Threshold: 3, WindowS: 60, DurationS: 3600})
	_ = Save(ctx, st, s)
	if on, d := h.Policy(ctx, "corvus/sensitive-files"); !on || d != 3600 {
		t.Errorf("on: %v %d", on, d)
	}
	if on, _ := h.Policy(ctx, "corvus/nope"); on {
		t.Error("unknown scenario bans")
	}
	if p, ok := h.GatewayConfig(ctx, autoban.DefaultSettings()).(GatewayPayload); !ok || len(p.S) != 2 || p.S[1].M != "on" {
		t.Errorf("gateway config: %+v", p)
	}
	h.Enforced(ctx, autoban.Hit{Scenario: "corvus/sensitive-files"}, time.Now()) // no poller: nothing
	var _ autoban.ScenarioHooks = h
}

// gateway: a /scenarios stand-in answering what the test sets
type gateway struct {
	mu     sync.Mutex
	body   string
	status int
	key    string
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.key = r.Header.Get(autoban.StatusKeyHeader)
	if g.status != 0 {
		w.WriteHeader(g.status)
	}
	_, _ = io.WriteString(w, g.body)
}

func (g *gateway) set(body string) {
	g.mu.Lock()
	g.body, g.status = body, 0
	g.mu.Unlock()
}

func rep(epoch string, sim, drop, errs, evict int64, samples string) string {
	return fmt.Sprintf(`{"epoch":%q,"n":{"p":{"sim":%d,"drop":%d,"sfull":0},"f":{"sim":0,"drop":0,"sfull":0},"z":{"sim":5}},`+
		`"err":{"p":%d,"f":0,"_":0,"q":3},"evict":{"corvus_scn":%d,"corvus_scn_sim":0,"other":9},"samples":%s}`, epoch, sim, drop, errs, evict, samples)
}

func TestPoller(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	g := &gateway{}
	srv := httptest.NewServer(g)
	defer srv.Close()
	p := &Poller{Store: st, URL: srv.URL, StatusKey: "k"}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	g.set(rep("e1", 3, 0, 0, 0, `[{"k":"p","ip":"203.0.113.7","host":"example.com","n":15,"window":30,"t":1797768000,"paths":["404 /a","404 /b"],"m":"sim","scn":"corvus/http-probing"},{"k":"x","scn":"corvus/nope"},{"scn":"corvus/sensitive-files","ip":"203.0.113.8"}]`))
	if err := p.Poll(ctx, now); err != nil {
		t.Fatal(err)
	}
	if g.key != "k" {
		t.Error("status key not sent")
	}
	c := p.Counts(ctx, now)["corvus/http-probing"]
	if c.Sim24h != 3 || c.Sim7d != 3 {
		t.Errorf("first poll counts all: %+v", c)
	}
	s := p.Samples("corvus/http-probing")
	if len(s) != 1 || s[0].Key != "203.0.113.7" || s[0].N != 15 || len(s[0].Paths) != 2 || s[0].Mode != "sim" || s[0].WindowS != 30 {
		t.Errorf("samples %+v", s)
	}
	if s := p.Samples("corvus/sensitive-files"); len(s) != 1 || s[0].Paths == nil {
		t.Errorf("sample found by its scenario id: %+v", s)
	}
	// the same counters again (samples are read once): nothing new; growth is the difference
	g.set(rep("e1", 3, 0, 0, 0, `[]`))
	_ = p.Poll(ctx, now.Add(15*time.Second))
	g.set(rep("e1", 5, 1, 2, 4, `{}`))
	_ = p.Poll(ctx, now.Add(30*time.Second))
	c = p.Counts(ctx, now.Add(time.Minute))["corvus/http-probing"]
	if c.Sim24h != 5 || c.Sim7d != 5 || c.Dropped24h != 1 || c.Errors24h != 2 {
		t.Errorf("deltas: %+v", c)
	}
	if ev, dr, er := p.Pressure(5*time.Minute, now.Add(time.Minute)); ev != 4 || dr != 1 || er != 2 {
		t.Errorf("pressure %d %d %d", ev, dr, er)
	}
	if ev, dr, er := p.Pressure(0, now.Add(time.Hour)); ev+dr+er != 0 {
		t.Errorf("pressure an hour later: %d %d %d", ev, dr, er)
	}
	// a restarted corvus-control continues from the stored counters: no double count
	p2 := &Poller{Store: st, URL: srv.URL}
	g.set(rep("e1", 6, 1, 2, 4, `[]`))
	_ = p2.Poll(ctx, now.Add(2*time.Minute))
	if c := p2.Counts(ctx, now.Add(2*time.Minute))["corvus/http-probing"]; c.Sim24h != 1 || c.Sim7d != 6 {
		t.Errorf("after a restart: %+v", c)
	}
	// a restarted gateway (new epoch, smaller counts): the whole count is new
	g.set(rep("e2", 2, 0, 0, 0, `[]`))
	_ = p2.Poll(ctx, now.Add(3*time.Minute))
	if c := p2.Counts(ctx, now.Add(3*time.Minute))["corvus/http-probing"]; c.Sim24h != 3 || c.Sim7d != 8 {
		t.Errorf("new epoch: %+v", c)
	}
	// a count that went down within the epoch (should not happen): counted from zero
	g.set(rep("e2", 1, 0, 0, 0, `[]`))
	_ = p2.Poll(ctx, now.Add(4*time.Minute))
	if c := p2.Counts(ctx, now.Add(4*time.Minute))["corvus/http-probing"]; c.Sim7d != 9 {
		t.Errorf("smaller count: %+v", c)
	}
	tot := p.Totals()
	if tot.Hits["corvus/http-probing"]["sim"] != 5 || tot.Dropped["corvus/http-probing"] != 1 || tot.Errors["corvus/http-probing"] != 2 ||
		tot.Evictions["corvus_scn"] != 4 || tot.Hits["corvus/sensitive-files"]["on"] != 0 {
		t.Errorf("totals %+v", tot)
	}
	// errors outside a scenario
	g.set(`{"epoch":"e3","n":{},"err":{"_":2},"evict":{},"samples":[]}`)
	_ = p2.Poll(ctx, now.Add(5*time.Minute))
	if p2.Totals().Errors["engine"] != 2 {
		t.Errorf("engine errors: %+v", p2.Totals().Errors)
	}
	// enforced bans (mode on)
	p.NoteEnforced(ctx, autoban.Hit{Scenario: "corvus/sensitive-files", IP: "203.0.113.9", Host: "h", N: 3, WindowS: 60, T: now.Unix()}, now)
	p.NoteEnforced(ctx, autoban.Hit{Scenario: "corvus/nope"}, now)
	p.NoteEnforced(ctx, autoban.Hit{Scenario: "corvus/sensitive-files", IP: "203.0.113.10"}, now.Add(time.Second))
	c = p.Counts(ctx, now.Add(time.Minute))["corvus/sensitive-files"]
	if c.On24h != 2 || c.On7d != 2 {
		t.Errorf("enforced counts: %+v", c)
	}
	if s := p.Samples("corvus/sensitive-files"); len(s) != 3 || s[0].Key != "203.0.113.10" || s[0].Mode != "on" || s[0].Paths == nil {
		t.Errorf("enforced samples: %+v", s)
	}
	// IPv6 clients: the gateway's /64 key becomes the ban key the console posts to
	// /api/bans and pre-fills in an exception (both for samples and enforced bans)
	g.set(`{"epoch":"e3","n":{},"err":{},"evict":{},"samples":[{"k":"p","ip":"2001:0db8:0001:0002","host":"h","n":15,"t":1797768300}]}`)
	_ = p.Poll(ctx, now.Add(5*time.Minute))
	if s := p.Samples("corvus/http-probing"); len(s) == 0 || s[0].Key != "2001:db8:1:2::/64" {
		t.Errorf("IPv6 sample key: %+v", s)
	}
	p.NoteEnforced(ctx, autoban.Hit{Scenario: "corvus/sensitive-files", IP: "2001:0db8:0001:0003"}, now.Add(2*time.Second))
	if s := p.Samples("corvus/sensitive-files"); s[0].Key != "2001:db8:1:3::/64" {
		t.Errorf("IPv6 enforced key: %+v", s[0])
	}
	if k := sampleKey("not-an-address"); k != "not-an-address" {
		t.Errorf("unreadable key kept as is: %q", k)
	}
	// the gateway is down or answers an error
	g.mu.Lock()
	g.status = http.StatusForbidden
	g.mu.Unlock()
	if err := p.Poll(ctx, now.Add(6*time.Minute)); err == nil {
		t.Error("an error answer is an error")
	}
	if at, e := p.LastPoll(); !at.Equal(now.Add(6*time.Minute)) || e == "" {
		t.Errorf("last poll %v %q", at, e)
	}
	g.set("not json")
	if err := p.Poll(ctx, now.Add(7*time.Minute)); err == nil {
		t.Error("unreadable answer")
	}
	if err := (&Poller{}).Poll(ctx, now); err == nil {
		t.Error("no URL")
	}
	if err := (&Poller{URL: "http://127.0.0.1:1/x"}).Poll(ctx, now); err == nil {
		t.Error("nothing listening")
	}
	if err := (&Poller{URL: "://bad"}).Poll(ctx, now); err == nil {
		t.Error("bad URL")
	}
	var empty Poller
	if ev, _, _ := empty.Pressure(time.Minute, now); ev != 0 {
		t.Error("empty poller")
	}
}

// Samples are bounded; the 24-hour counts drop minutes older than a day; old daily
// counts are pruned.
func TestPollerBoundsAndPrune(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	p := &Poller{Store: st}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for i := 0; i < maxSamples+10; i++ {
		p.NoteEnforced(ctx, autoban.Hit{Scenario: "corvus/http-probing", IP: fmt.Sprint(i), T: now.Unix() + int64(i)}, now)
	}
	if s := p.Samples("corvus/http-probing"); len(s) != maxSamples || s[0].Key != fmt.Sprint(maxSamples+9) {
		t.Errorf("samples bounded, newest first: %d %+v", len(s), s[0])
	}
	if c := p.Counts(ctx, now.Add(25*time.Hour))["corvus/http-probing"]; c.On24h != 0 {
		t.Errorf("a day later: %+v", c)
	}
	_ = st.AddScenarioStats(ctx, "2026-10-01", "corvus/http-probing", "sim", 4)
	g := &gateway{body: `{"epoch":"e","n":{},"err":{},"evict":{},"samples":[]}`}
	srv := httptest.NewServer(g)
	defer srv.Close()
	p.URL = srv.URL
	if err := p.Poll(ctx, now); err != nil {
		t.Fatal(err)
	}
	if rows, _ := st.ScenarioStats(ctx, "2000-01-01"); len(rows) != 1 || rows[0].Day != "2026-12-20" {
		t.Errorf("pruned: %+v", rows)
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { p.Run(runCtx, time.Millisecond); close(done) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
}
