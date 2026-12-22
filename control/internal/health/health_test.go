package health

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"corvus/control/internal/store"
)

type fake struct {
	running  atomic.Bool
	probeOK  atomic.Bool
	probes   atomic.Int64
	actives  atomic.Int64
	mu       sync.Mutex
	version  *store.ConfigVersion
	activeEr error
	srv      *httptest.Server
}

func newFake(t *testing.T) (*fake, *Handler) {
	f := &fake{version: &store.ConfigVersion{ID: 3, ConfigRev: 7}}
	f.running.Store(true)
	f.probeOK.Store(true)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.probes.Add(1)
		if !f.probeOK.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		io.WriteString(w, "ok\n")
	}))
	t.Cleanup(f.srv.Close)
	h := &Handler{
		Gateway:  func() bool { return f.running.Load() },
		ProbeURL: f.srv.URL + "/healthz",
		Active: func(context.Context) (*store.ConfigVersion, error) {
			f.actives.Add(1)
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.version, f.activeEr
		},
	}
	return f, h
}

func (f *fake) set(v *store.ConfigVersion, err error) {
	f.mu.Lock()
	f.version, f.activeEr = v, err
	f.mu.Unlock()
}

// clock is a settable time source; each step moves past the cache.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) step()          { c.mu.Lock(); c.t = c.t.Add(2 * cacheFor); c.mu.Unlock() }

func get(t *testing.T, h http.Handler, method, path string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("%s %s: Cache-Control %q", method, path, cc)
	}
	return rec.Code, rec.Body.String()
}

var words = map[string]bool{
	"ok\n": true, "not-found\n": true, "method-not-allowed\n": true, "": true,
	Ready + "\n": true, Stopping + "\n": true, Starting + "\n": true, GatewayDown + "\n": true,
	DBDown + "\n": true, SafeMode + "\n": true, NoConfig + "\n": true,
}

func TestReadinessWords(t *testing.T) {
	f, h := newFake(t)
	c := &clock{t: time.Unix(1000, 0)}
	h.now = c.now
	expect := func(code int, word string) {
		t.Helper()
		c.step()
		gotCode, body := get(t, h, http.MethodGet, "/readyz")
		if gotCode != code || body != word+"\n" {
			t.Fatalf("readyz = %d %q, want %d %q", gotCode, body, code, word)
		}
	}
	// liveness never depends on readiness
	if code, body := get(t, h, http.MethodGet, "/healthz"); code != 200 || body != "ok\n" {
		t.Fatalf("healthz = %d %q", code, body)
	}
	expect(503, Starting)
	h.SetStarted()
	expect(200, Ready)

	f.set(&store.ConfigVersion{ID: 4, ConfigRev: -1}, nil) // SAFE MODE version
	expect(503, SafeMode)
	f.set(nil, store.ErrNotFound)
	expect(503, NoConfig)
	f.set(nil, errors.New("connection refused to db.internal:5432"))
	expect(503, DBDown)

	// the gateway outranks the database checks
	f.probeOK.Store(false)
	expect(503, GatewayDown)
	f.probeOK.Store(true)
	f.running.Store(false)
	expect(503, GatewayDown)
	f.running.Store(true)
	f.set(&store.ConfigVersion{ID: 5, ConfigRev: 8}, nil)
	expect(200, Ready)

	// stopping outranks everything, and it is not cached
	h.SetStopping()
	if code, body := get(t, h, http.MethodGet, "/readyz"); code != 503 || body != Stopping+"\n" {
		t.Fatalf("stopping: %d %q", code, body)
	}
	if code, body := get(t, h, http.MethodGet, "/healthz"); code != 200 || body != "ok\n" {
		t.Fatalf("healthz while stopping = %d %q", code, body)
	}
}

// Without a gateway (CORVUS_GATEWAY=false) only the database counts.
func TestReadinessWithoutGateway(t *testing.T) {
	f, h := newFake(t)
	h.Gateway, h.ProbeURL = nil, ""
	c := &clock{t: time.Unix(1000, 0)}
	h.now = c.now
	h.SetStarted()
	for _, tc := range []struct {
		v    *store.ConfigVersion
		err  error
		want string
	}{
		{&store.ConfigVersion{ConfigRev: 2}, nil, Ready},
		{nil, store.ErrNotFound, Ready},
		{&store.ConfigVersion{ConfigRev: -1}, nil, Ready}, // no gateway serves it
		{nil, errors.New("database is locked"), DBDown},
	} {
		f.set(tc.v, tc.err)
		c.step()
		if got := h.Readiness(context.Background()); got != tc.want {
			t.Errorf("%+v %v: %q, want %q", tc.v, tc.err, got, tc.want)
		}
	}
	if f.probes.Load() != 0 {
		t.Fatalf("probed a gateway that does not exist")
	}
}

// Results are reused for cacheFor, so probes do not reach the gateway and the database
// once per request.
func TestReadinessCached(t *testing.T) {
	f, h := newFake(t)
	c := &clock{t: time.Unix(1000, 0)}
	h.now = c.now
	h.SetStarted()
	for i := 0; i < 20; i++ {
		if code, _ := get(t, h, http.MethodGet, "/readyz"); code != 200 {
			t.Fatalf("code %d", code)
		}
	}
	if p, a := f.probes.Load(), f.actives.Load(); p != 1 || a != 1 {
		t.Fatalf("probes %d, active lookups %d within the cache period; want 1 and 1", p, a)
	}
	f.probeOK.Store(false)
	if code, _ := get(t, h, http.MethodGet, "/readyz"); code != 200 {
		t.Fatalf("cached answer changed early: %d", code)
	}
	c.step()
	if code, body := get(t, h, http.MethodGet, "/readyz"); code != 503 || body != GatewayDown+"\n" {
		t.Fatalf("after the cache period: %d %q", code, body)
	}
	if p := f.probes.Load(); p != 2 {
		t.Fatalf("probes %d, want 2", p)
	}
}

// A hanging gateway status endpoint makes the node unready instead of hanging the check.
func TestProbeTimeout(t *testing.T) {
	block := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(block)
	_, h := newFake(t)
	h.ProbeURL = slow.URL
	h.Client = &http.Client{Timeout: 50 * time.Millisecond}
	h.SetStarted()
	if got := h.Readiness(context.Background()); got != GatewayDown {
		t.Fatalf("got %q", got)
	}
}

func TestMethodsAndPaths(t *testing.T) {
	_, h := newFake(t)
	h.SetStarted()
	for _, c := range []struct {
		method, path string
		code         int
	}{
		{http.MethodHead, "/healthz", 200},
		{http.MethodHead, "/readyz", 200},
		{http.MethodPost, "/healthz", 405},
		{http.MethodDelete, "/readyz", 405},
		{http.MethodGet, "/", 404},
		{http.MethodGet, "/metrics", 404},
		{http.MethodGet, "/readyz/", 404},
		{http.MethodPost, "/nope", 404},
	} {
		code, body := get(t, h, c.method, c.path)
		if code != c.code {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, code, c.code)
		}
		if c.method == http.MethodHead && body != "" {
			t.Errorf("HEAD %s has a body %q", c.path, body)
		}
		if !words[body] {
			t.Errorf("%s %s: unexpected body %q", c.method, c.path, body)
		}
	}
}

// No answer carries anything but a fixed word, whatever the state and the error text.
func TestBodiesAreFixedWords(t *testing.T) {
	f, h := newFake(t)
	c := &clock{t: time.Unix(1000, 0)}
	h.now = c.now
	h.SetStarted()
	for _, err := range []error{nil, store.ErrNotFound, errors.New("pq: password authentication failed for user corvus at 10.0.0.5")} {
		f.set(&store.ConfigVersion{ID: 9, ConfigRev: 12, Dir: "/data/nginx/v9", Email: "admin@example.com"}, err)
		for _, p := range []string{"/healthz", "/readyz"} {
			c.step()
			_, body := get(t, h, http.MethodGet, p)
			if !words[body] || strings.Contains(body, "10.0.0.5") {
				t.Errorf("%s: body %q", p, body)
			}
		}
	}
}

// Concurrent readers while the process starts stopping (go test -race).
func TestReadinessConcurrent(t *testing.T) {
	_, h := newFake(t)
	h.SetStarted()
	srv := httptest.NewServer(h)
	defer srv.Close()
	var wg sync.WaitGroup
	var stopped atomic.Bool
	errs := make(chan string, 1000)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				after := stopped.Load()
				resp, err := http.Get(srv.URL + "/readyz")
				if err != nil {
					errs <- err.Error()
					return
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if !words[string(b)] {
					errs <- "body " + string(b)
				}
				if after && string(b) != Stopping+"\n" {
					errs <- "after stopping: " + string(b)
				}
			}
		}()
	}
	time.Sleep(5 * time.Millisecond)
	h.SetStopping()
	stopped.Store(true)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

func TestServerLimits(t *testing.T) {
	s := (&Handler{}).Server(":9200")
	if s.ReadHeaderTimeout == 0 || s.ReadTimeout == 0 || s.WriteTimeout == 0 || s.MaxHeaderBytes > 4<<10 || s.MaxHeaderBytes == 0 {
		t.Fatalf("limits: %+v", s)
	}
}

// A prober that gives up (its request context is cancelled) must not leave a false
// "gateway-down" or "db-down" in the cache for everyone else.
func TestReadinessIgnoresCallerCancel(t *testing.T) {
	f, h := newFake(t)
	h.Active = func(ctx context.Context) (*store.ConfigVersion, error) {
		f.actives.Add(1)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return f.version, nil
	}
	c := &clock{t: time.Unix(1000, 0)}
	h.now = c.now
	h.SetStarted()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := h.Readiness(ctx); got != Ready {
		t.Fatalf("cancelled caller: %q, want %q", got, Ready)
	}
	if got := h.Readiness(context.Background()); got != Ready {
		t.Fatalf("next caller within the cache: %q, want %q", got, Ready)
	}
	if f.probes.Load() != 1 || f.actives.Load() != 1 {
		t.Fatalf("probes %d, actives %d, want 1 and 1", f.probes.Load(), f.actives.Load())
	}

	// the same through the handler: a request whose client already left
	c.step()
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != Ready {
		t.Fatalf("cancelled request: %d %q", rec.Code, rec.Body.String())
	}
	if code, body := get(t, h, http.MethodGet, "/readyz"); code != http.StatusOK || strings.TrimSpace(body) != Ready {
		t.Fatalf("after a cancelled request: %d %q", code, body)
	}
}
