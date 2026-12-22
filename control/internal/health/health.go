// Package health serves the optional health listener (CORVUS_HEALTH_LISTEN): /healthz
// for liveness and /readyz for readiness, for container health checks, keepalived and
// load balancers. It is unauthenticated, so every answer is one fixed status word: no
// versions, paths, host names or error text.
package health

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"corvus/control/internal/deploy"
	"corvus/control/internal/store"
)

// Readiness words, in the order they are checked.
const (
	Ready       = "ready"
	Stopping    = "stopping"     // shutting down (set before the gateway's graceful stop)
	Starting    = "starting"     // the startup deployment has not finished yet
	GatewayDown = "gateway-down" // the gateway process is not running or does not answer
	DBDown      = "db-down"      // the configuration database does not answer
	SafeMode    = "safe-mode"    // the gateway serves the SAFE MODE configuration
	NoConfig    = "no-config"    // nothing has been deployed yet
)

// cacheFor is how long a readiness result is reused, so a busy prober (or anyone who can
// reach the listener) does not turn into load on the gateway and the database.
const cacheFor = time.Second

// Handler answers /healthz and /readyz.
type Handler struct {
	// Gateway reports whether the gateway process runs; nil when this node runs no
	// gateway (CORVUS_GATEWAY=false), and readiness then only needs the database.
	Gateway func() bool
	// ProbeURL is the gateway's own health check (the status port's /healthz); "" = none.
	ProbeURL string
	// Client for ProbeURL (nil: a client with a 1 s timeout).
	Client *http.Client
	// Active returns the active configuration version (store.ErrNotFound: none yet).
	Active func(ctx context.Context) (*store.ConfigVersion, error)

	started, stopping atomic.Bool

	mu       sync.Mutex
	at       time.Time
	cached   string
	now      func() time.Time // tests
	probeCli *http.Client
	once     sync.Once
}

// SetStarted marks the startup deployment as done (deployed, fallen back or failed).
func (h *Handler) SetStarted() { h.started.Store(true) }

// SetStopping marks the process as shutting down: /readyz answers 503 from now on.
func (h *Handler) SetStopping() { h.stopping.Store(true) }

func (h *Handler) clock() time.Time {
	if h.now != nil {
		return h.now()
	}
	return time.Now()
}

func (h *Handler) client() *http.Client {
	h.once.Do(func() {
		h.probeCli = h.Client
		if h.probeCli == nil {
			h.probeCli = &http.Client{Timeout: time.Second}
		}
	})
	return h.probeCli
}

// Readiness returns the readiness word (Ready or the reason it is not ready).
func (h *Handler) Readiness(ctx context.Context) string {
	if h.stopping.Load() {
		return Stopping
	}
	if !h.started.Load() {
		return Starting
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if now := h.clock(); h.cached != "" && now.Sub(h.at) >= 0 && now.Sub(h.at) < cacheFor {
		return h.cached
	}
	// The result is shared with every prober for cacheFor, so the caller going away
	// (closing its connection cancels its context) must not turn into a cached
	// "gateway-down" or "db-down": the check runs on its own bounded timeouts instead.
	h.cached = h.check(context.WithoutCancel(ctx))
	h.at = h.clock()
	return h.cached
}

func (h *Handler) check(ctx context.Context) string {
	if h.Gateway != nil {
		if !h.Gateway() || !h.probe(ctx) {
			return GatewayDown
		}
	}
	if h.Active == nil {
		return Ready
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	v, err := h.Active(ctx)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if h.Gateway == nil {
			return Ready // a node without a gateway serves no configuration
		}
		return NoConfig
	case err != nil:
		return DBDown
	case h.Gateway != nil && deploy.IsSafeMode(v):
		return SafeMode
	}
	return Ready
}

func (h *Handler) probe(ctx context.Context) bool {
	if h.ProbeURL == "" {
		return true
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.ProbeURL, nil)
	if err != nil {
		return false
	}
	resp, err := h.client().Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/healthz" && r.URL.Path != "/readyz" {
		write(w, r, http.StatusNotFound, "not-found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		write(w, r, http.StatusMethodNotAllowed, "method-not-allowed")
		return
	}
	if r.URL.Path == "/healthz" {
		// liveness: the process serves requests
		write(w, r, http.StatusOK, "ok")
		return
	}
	word := h.Readiness(r.Context())
	code := http.StatusOK
	if word != Ready {
		code = http.StatusServiceUnavailable
	}
	write(w, r, code, word)
}

func write(w http.ResponseWriter, r *http.Request, code int, word string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(word + "\n"))
	}
}

// Server returns the HTTP server for addr with tight limits: the listener answers short
// fixed words only.
func (h *Handler) Server(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    4 << 10,
	}
}
