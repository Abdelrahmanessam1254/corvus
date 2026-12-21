// Package api is the Corvus admin REST API (JSON over HTTPS on the admin port).
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"corvus/control/internal/alerts"
	"corvus/control/internal/auth"
	"corvus/control/internal/autoban"
	"corvus/control/internal/compiler"
	"corvus/control/internal/conncheck"
	"corvus/control/internal/deploy"
	"corvus/control/internal/gateway"
	"corvus/control/internal/hints"
	"corvus/control/internal/history"
	"corvus/control/internal/live"
	"corvus/control/internal/scenario"
	"corvus/control/internal/signin"
	"corvus/control/internal/store"
	"corvus/control/internal/traffic"
	"corvus/control/internal/underattack"
	"corvus/control/internal/update"
	"corvus/control/internal/validate"
)

type Server struct {
	Store        *store.Store
	Deployer     *deploy.Deployer
	Paths        compiler.Paths
	Live         *live.Live
	Setup        *auth.SetupToken
	Limiter      *auth.Limiter
	UI           http.Handler
	SecureCookie bool
	Proxies      *ConsoleProxies // who may report the visitor address (nil = nobody)
	Version      string
	Updates      *update.Checker // nil when update checks are off
	Traffic      *traffic.Collector
	Gateway      func() (running bool, since time.Time) // nil when running without a gateway

	// GatewayProblem says why the gateway is down ("" while it runs); may be nil.
	GatewayProblem func() string
	// UpstreamFailures returns the latest upstream failure per server block from the
	// gateway log (why a host answers 502/504); nil without a gateway.
	UpstreamFailures func() []gateway.UpstreamFailure
	// ConnCheck checks forward targets ("Check connection"); nil = the gateway's resolver.
	ConnCheck *conncheck.Checker

	ACME         ACMEService
	NPMImportDir string
	DataKey      []byte // AES-256 key for secrets stored in the database
	MFA          *auth.MFAChallenges
	AcctLimiter  *auth.Limiter // failed sign-ins per account (in addition to per IP)
	Alerts       *alerts.Engine
	GeoIP        GeoIPService // country database for security rules (nil = unavailable)
	AutoBan      *autoban.Service
	Scenarios    *scenario.Poller     // behaviour scenario counters (nil = none)
	UnderAttack  *underattack.Service // automatic under-attack mode (nil = unavailable)
	// SigninSessions pushes login page session versions to the gateway (nil = none).
	SigninSessions *signin.Sessions
	History        *history.Service
	Rules          RulesService
	Feeds          ListFeeds // URL-fed lists (nil = unavailable)
	allow          allowCache
	connLimit      *auth.Limiter // connection checks per user
	connSem        chan struct{} // connection checks running at once (all users)
	ssoRT          ssoRuntime    // OIDC sign-in flows + provider cache (sso.go)
}

type ctxKey struct{}

func userFrom(r *http.Request) *store.User {
	u, _ := r.Context().Value(ctxKey{}).(*store.User)
	return u
}

func userID(r *http.Request) *int64 {
	if u := userFrom(r); u != nil {
		return &u.ID
	}
	return nil
}

// Handler builds the full HTTP handler (API + embedded UI).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	if s.connLimit == nil {
		s.connLimit = auth.NewLimiter(connCheckPerMinute, time.Minute)
	}
	if s.connSem == nil {
		s.connSem = make(chan struct{}, connCheckConcurrent)
	}
	pub := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, h) }
	priv := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.requireAuth(h)) }           // any signed-in user
	op := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.requireRole("operator", h)) } // change configuration
	adm := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.requireRole("admin", h)) }   // users & system settings

	pub("GET /api/status", s.handleStatus)
	pub("POST /api/setup", s.handleSetup)
	pub("POST /api/auth/login", s.handleLogin)
	pub("GET /api/auth/sso", s.publicSSO) // SSO (OIDC), sso.go
	pub("GET /api/auth/oidc/start", s.oidcStart)
	pub("GET /api/auth/oidc/callback", s.oidcCallback)
	adm("GET /api/settings/sso", s.getSSOSettings)
	adm("PUT /api/settings/sso", s.putSSOSettings)
	adm("POST /api/settings/sso/test", s.testSSODiscovery)
	priv("POST /api/auth/logout", s.handleLogout)
	priv("GET /api/auth/me", s.handleMe)
	priv("POST /api/auth/password", s.handlePassword)

	priv("GET /api/overview", s.handleOverview)

	priv("GET /api/proxy-hosts", s.listProxyHosts)
	op("POST /api/proxy-hosts", s.createProxyHost)
	priv("GET /api/proxy-hosts/{id}", s.getProxyHost)
	op("PUT /api/proxy-hosts/{id}", s.updateProxyHost)
	op("PATCH /api/proxy-hosts/{id}", s.patchProxyHost)
	op("DELETE /api/proxy-hosts/{id}", s.deleteProxyHost)
	op("POST /api/proxy-hosts/{id}/under-attack/deactivate", s.deactivateUnderAttack)
	op("POST /api/proxy-hosts/check", s.checkConnection)          // conncheck.go
	op("POST /api/proxy-hosts/page-preview", s.previewStaticPage) // staticpage.go
	priv("GET /api/upstream-errors", s.listUpstreamErrors)
	priv("GET /api/under-attack", s.listUnderAttack)

	priv("GET /api/redirection-hosts", s.listRedirectionHosts)
	op("POST /api/redirection-hosts", s.createRedirectionHost)
	priv("GET /api/redirection-hosts/{id}", s.getRedirectionHost)
	op("PUT /api/redirection-hosts/{id}", s.updateRedirectionHost)
	op("PATCH /api/redirection-hosts/{id}", s.patchRedirectionHost)
	op("DELETE /api/redirection-hosts/{id}", s.deleteRedirectionHost)

	priv("GET /api/streams", s.listStreams)
	op("POST /api/streams", s.createStream)
	priv("GET /api/streams/{id}", s.getStream)
	op("PUT /api/streams/{id}", s.updateStream)
	op("PATCH /api/streams/{id}", s.patchStream)
	op("DELETE /api/streams/{id}", s.deleteStream)

	priv("GET /api/waitrooms", s.listWaitrooms)
	op("POST /api/waitrooms", s.createWaitroom)
	op("PUT /api/waitrooms/{id}", s.updateWaitroom)
	op("DELETE /api/waitrooms/{id}", s.deleteWaitroom)
	priv("GET /api/waitrooms/{id}/live", s.waitroomLive)

	priv("GET /api/certificates", s.listCertificates)
	op("POST /api/certificates", s.uploadCertificate)
	op("PUT /api/certificates/{id}", s.replaceCertificate)
	op("DELETE /api/certificates/{id}", s.deleteCertificate)

	priv("GET /api/deployments", s.listDeployments)
	op("POST /api/deployments", s.redeploy)
	priv("GET /api/deployments/{id}/files", s.deploymentFiles)
	op("POST /api/deployments/{id}/rollback", s.rollback)

	priv("GET /api/audit", s.listAudit)

	adm("GET /api/users", s.listUsers)
	adm("POST /api/users", s.createUser)
	adm("PUT /api/users/{id}", s.updateUser)
	adm("DELETE /api/users/{id}", s.deleteUser)
	adm("POST /api/users/{id}/reset-mfa", s.resetUserMFA)
	adm("POST /api/users/{id}/reset-sso", s.resetUserSSO)

	priv("GET /api/rate-limits", s.listRateLimits)
	op("POST /api/rate-limits", s.createRateLimit)
	op("PUT /api/rate-limits/{id}", s.updateRateLimit)
	op("DELETE /api/rate-limits/{id}", s.deleteRateLimit)

	priv("GET /api/security-rules", s.listSecurityRules)
	op("POST /api/security-rules", s.createSecurityRule)
	op("PUT /api/security-rules/order", s.reorderSecurityRules)
	op("PUT /api/security-rules/{id}", s.updateSecurityRule)
	op("PATCH /api/security-rules/{id}", s.patchSecurityRule)
	op("DELETE /api/security-rules/{id}", s.deleteSecurityRule)
	priv("GET /api/security-rules/events", s.securityRuleEvents)
	priv("GET /api/security-rules/geoip", s.geoipStatus)
	adm("POST /api/security-rules/geoip/refresh", s.geoipRefresh)
	priv("GET /api/rule-templates", s.listTemplates)
	op("POST /api/security-rules/from-template", s.ruleFromTemplate)

	priv("GET /api/security-exceptions", s.listSecurityExceptions) // security_exceptions.go
	priv("GET /api/security-exceptions/{id}", s.getSecurityException)
	priv("GET /api/security-exceptions/{id}/hits", s.securityExceptionHits) // security_exceptions_hits.go
	op("POST /api/security-exceptions", s.createSecurityException)
	op("POST /api/security-exceptions/suggest", s.suggestException) // security_exceptions_suggest.go
	op("POST /api/security-exceptions/preview", s.previewException)
	op("PUT /api/security-exceptions/{id}", s.updateSecurityException)
	op("PATCH /api/security-exceptions/{id}", s.patchSecurityException)
	op("DELETE /api/security-exceptions/{id}", s.deleteSecurityException)
	priv("GET /api/managed-rules", s.managedRules)
	priv("GET /api/bots", s.getBots) // bots.go: verified bots (ADR-011)
	adm("PUT /api/settings/bots", s.putBotSettings)
	adm("PUT /api/settings/managed-rules", s.putManagedRules)
	adm("POST /api/managed-rules/check", s.checkManagedRules)
	adm("POST /api/managed-rules/upload", s.uploadManagedRules)
	adm("GET /api/settings/retention", s.getRetention)
	adm("PUT /api/settings/retention", s.putRetention)
	op("GET /api/traffic/archives", s.listArchives)
	op("GET /api/traffic/archives/{name}", s.downloadArchive)
	priv("GET /api/bans", s.listBans)
	op("POST /api/bans", s.createBan)
	op("DELETE /api/bans/{id}", s.deleteBan)
	op("POST /api/bans/{id}/permanent", s.permanentBan)
	priv("GET /api/settings/autoban", s.getAutoBan)
	op("PUT /api/settings/autoban", s.putAutoBan)
	priv("GET /api/scenarios", s.listScenarios) // behaviour scenarios, scenarios.go
	op("PUT /api/scenarios/{name}", s.putScenario)
	op("POST /api/scenarios/{name}/reset", s.resetScenario)
	priv("GET /api/settings/pages", s.getPages) // custom block / error pages (pages.go)
	op("PUT /api/settings/pages/{page}", s.putPage)
	op("POST /api/settings/pages/{page}/reset", s.putPage)
	op("PUT /api/settings/unknown-hosts", s.putUnknownHosts)
	priv("GET /api/ip-lists", s.listIPLists)
	op("POST /api/ip-lists", s.createIPList)
	op("PUT /api/ip-lists/{id}", s.updateIPList)
	op("POST /api/ip-lists/{id}/refresh", s.refreshIPList)
	priv("GET /api/ip-lists/{id}/entries", s.ipListEntries) // iplist_entries.go
	priv("GET /api/ip-lists/{id}/check", s.ipListCheck)
	op("DELETE /api/ip-lists/{id}", s.deleteIPList)

	priv("GET /api/signin-users", s.listSigninUsers) // signin.go: login page users (#294)
	op("POST /api/signin-users", s.createSigninUser)
	op("PUT /api/signin-users/{id}", s.updateSigninUser)
	op("DELETE /api/signin-users/{id}", s.deleteSigninUser)
	op("POST /api/signin-users/{id}/end-sessions", s.endSigninSessions)
	op("POST /api/signin-users/{id}/reset-mfa", s.resetSigninMFA)
	op("POST /api/signin-users/{id}/enroll-code", s.issueSigninEnrollCode)
	priv("GET /api/signin-groups", s.listSigninGroups)
	op("POST /api/signin-groups", s.createSigninGroup)
	op("PUT /api/signin-groups/{id}", s.updateSigninGroup)
	op("DELETE /api/signin-groups/{id}", s.deleteSigninGroup)

	priv("GET /api/access-lists", s.listAccessLists)
	op("POST /api/access-lists", s.createAccessList)
	op("PUT /api/access-lists/{id}", s.updateAccessList)
	op("DELETE /api/access-lists/{id}", s.deleteAccessList)

	priv("GET /api/settings/network", s.getNetwork)
	adm("PUT /api/settings/network", s.putNetwork)
	adm("POST /api/settings/network/cloudflare/refresh", s.refreshCloudflare)

	priv("GET /api/traffic/summary", s.trafficSummary)
	priv("GET /api/traffic/timeseries", s.trafficTimeseries)
	priv("GET /api/traffic/hosts", s.trafficHosts)
	priv("GET /api/traffic/top-paths", s.trafficTopPaths)
	priv("GET /api/traffic/logs", s.trafficLogs)
	priv("GET /api/traffic/logs/ref/{rid}", s.trafficLogRef)
	priv("GET /api/traffic/events", s.trafficEvents)

	op("POST /api/certificates/acme", s.issueACME)
	priv("GET /api/acme/dns-providers", s.dnsProviders)
	op("POST /api/certificates/{id}/renew", s.renewACME)
	priv("GET /api/dns-credentials", s.listDNSCredentials) // dns_credentials.go
	op("POST /api/dns-credentials", s.createDNSCredential)
	op("PUT /api/dns-credentials/{id}", s.updateDNSCredential)
	op("DELETE /api/dns-credentials/{id}", s.deleteDNSCredential)

	priv("POST /api/auth/mfa/setup", s.mfaSetup)
	priv("POST /api/auth/mfa/enable", s.mfaEnable)
	priv("POST /api/auth/mfa/disable", s.mfaDisable)
	pub("POST /api/auth/login/mfa", s.handleLoginMFA)

	adm("POST /api/import/npm/preview", s.npmPreview)
	adm("POST /api/import/npm/apply", s.npmApply)

	priv("GET /preview/wait/{room}", s.previewWaitPage)

	priv("GET /api/alerts/channels", s.listChannels)
	op("POST /api/alerts/channels", s.createChannel)
	op("PUT /api/alerts/channels/{id}", s.updateChannel)
	op("DELETE /api/alerts/channels/{id}", s.deleteChannel)
	op("POST /api/alerts/channels/{id}/test", s.testChannel)
	priv("GET /api/alerts/rules", s.getAlertRules)
	op("PUT /api/alerts/rules", s.putAlertRules)
	priv("GET /api/alerts/history", s.alertHistory)
	priv("GET /api/alerts/active", s.alertActive)

	// API tokens (managed with a real admin session only) and Prometheus metrics (Bearer token).
	mux.Handle("GET /api/tokens", s.admSession(s.listTokens))
	mux.Handle("POST /api/tokens", s.admSession(s.createToken))
	mux.Handle("DELETE /api/tokens/{id}", s.admSession(s.deleteToken))
	mux.Handle("GET /metrics", http.HandlerFunc(s.handleMetrics))

	// Backup & restore (contains secrets: admin with a real session only).
	mux.Handle("GET /api/backup", s.admSession(s.downloadBackup))
	mux.Handle("GET /api/backup/restore", s.admSession(s.getRestore))
	mux.Handle("POST /api/backup/restore", s.admSession(s.uploadRestore))
	mux.Handle("POST /api/backup/restore/confirm", s.admSession(s.confirmRestore))
	mux.Handle("DELETE /api/backup/restore", s.admSession(s.discardRestore))

	mux.Handle("/api/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "not_found", "unknown API endpoint")
	}))
	if s.UI != nil {
		mux.Handle("/", s.UI)
	}
	return securityHeaders(s.realIP(s.adminAllow(s.csrf(mux))))
}

// ------------------------------------------------------------------ middleware

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// csrf: state-changing API calls must carry X-Corvus-Request (not settable cross-site
// without CORS, which we never grant) and, when present, a same-origin Origin header.
func (s *Server) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, bearer := bearerToken(r) // Bearer requests are not cookie-authenticated (see tokens.go)
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Method != http.MethodGet && r.Method != http.MethodHead && !bearer {
			if r.Header.Get("X-Corvus-Request") != "1" {
				writeErr(w, http.StatusForbidden, "csrf", "missing X-Corvus-Request header")
				return
			}
			if o := r.Header.Get("Origin"); o != "" {
				if u, err := url.Parse(o); err != nil || u.Host != r.Host {
					writeErr(w, http.StatusForbidden, "csrf", "cross-origin request rejected")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tok, ok := bearerToken(r); ok { // API token: exclusive of the session cookie
			s.authBearer(w, r, tok, next)
			return
		}
		c, err := r.Cookie(auth.SessionCookie)
		if err != nil || c.Value == "" {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "login required")
			return
		}
		u, err := s.Store.SessionUser(r.Context(), auth.TokenHash(c.Value))
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "session expired")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	})
}

// ------------------------------------------------------------------ helpers

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// apiError is the body of an error response (fields in JSON key order). Hint is a
// code (internal/hints) the console turns into an actionable sentence.
type apiError struct {
	Error     string          `json:"error"`
	Fields    validate.Errors `json:"fields,omitempty"`
	Hint      string          `json:"hint,omitempty"`
	Message   string          `json:"message"`
	VersionID int64           `json:"version_id,omitempty"`
}

func writeErr(w http.ResponseWriter, code int, kind, msg string) {
	writeErrHint(w, code, kind, msg, "")
}

// writeErrHint is writeErr with a hint code; an empty hint is omitted.
func writeErrHint(w http.ResponseWriter, code int, kind, msg, hint string) {
	writeJSON(w, code, apiError{Error: kind, Message: msg, Hint: hint})
}

// failFieldHint reports a validation error on one field together with a hint code.
func failFieldHint(w http.ResponseWriter, field, code, msg, hint string) {
	verr := validate.Errors{{Field: field, Code: code, Message: msg}}
	writeJSON(w, http.StatusUnprocessableEntity, apiError{Error: "validation", Message: verr.Error(), Fields: verr, Hint: hint})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeLimit(w, r, v, 1<<20)
}

// decodeLimit is decode with its own body limit in bytes.
func decodeLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid id")
		return 0, false
	}
	return id, true
}

// fail maps domain errors to HTTP responses.
func fail(w http.ResponseWriter, err error) {
	var verr validate.Errors
	var terr *deploy.TestError
	var cerr conflictError
	var naerr *gateway.NotAcceptedError
	switch {
	case errors.As(err, &verr):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation", "message": verr.Error(), "fields": verr})
	case errors.As(err, &terr):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "config_rejected",
			"message": "the gateway rejected the generated configuration; nothing was changed", "output": terr.Output, "version_id": terr.VersionID,
			"hint": hints.Deploy(terr.Output)})
	case errors.As(err, &naerr):
		// nginx -t passed but the reload did not take effect (e.g. a port already in use)
		e := apiError{Error: "reload_rejected", Message: naerr.Error(), Hint: hints.Reload(naerr.Error())}
		if rerr := (*deploy.ReloadError)(nil); errors.As(err, &rerr) {
			e.VersionID = rerr.VersionID
		}
		writeJSON(w, http.StatusUnprocessableEntity, e)
	case errors.As(err, &cerr):
		writeErr(w, http.StatusConflict, "conflict", cerr.Error())
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "not found")
	default:
		slog.Error("api error", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "internal error")
	}
}

type conflictError struct{ msg string }

func (e conflictError) Error() string { return e.msg }

func (s *Server) audit(r *http.Request, action, target string, detail any) {
	if err := s.Store.Audit(r.Context(), userID(r), action, target, auditDetail(r, detail), clientIP(r)); err != nil {
		slog.Error("audit write failed", "err", err)
	}
}

// ------------------------------------------------------------------ status & auth

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	n, err := s.Store.CountUsers(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"setup_required": n == 0, "version": s.Version})
}

func (s *Server) setSession(w http.ResponseWriter, r *http.Request, u *store.User) error {
	token := auth.RandomToken(32)
	if err := s.Store.CreateSession(r.Context(), auth.TokenHash(token), u.ID, auth.SessionTTL, clientIP(r), r.UserAgent()); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: auth.SessionCookie, Value: token, Path: "/", HttpOnly: true,
		Secure: s.secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: int(auth.SessionTTL.Seconds())})
	return nil
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token    string `json:"token"`
		Email    string `json:"email"`
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if !decode(w, r, &in) {
		return
	}
	ip := clientIP(r)
	if blocked, wait := s.Limiter.Blocked(ip); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, try again later")
		return
	}
	n, err := s.Store.CountUsers(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	if n > 0 {
		writeErr(w, http.StatusConflict, "already_setup", "an administrator already exists")
		return
	}
	// The token is checked first, so requests without it cost no password hashing.
	token := strings.TrimSpace(in.Token)
	if !s.Setup.Consume(token) {
		s.Limiter.Fail(ip)
		writeErr(w, http.StatusForbidden, "invalid_token", "invalid setup token (see the corvus container logs)")
		return
	}
	in.Email = strings.TrimSpace(in.Email)
	var verr validate.Errors
	if !strings.Contains(in.Email, "@") || len(in.Email) > 254 {
		verr = append(verr, validate.FieldError{Field: "email", Code: "invalid", Message: "invalid email"})
	}
	if strings.TrimSpace(in.Name) == "" {
		in.Name = strings.SplitN(in.Email, "@", 2)[0]
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		verr = append(verr, validate.FieldError{Field: "password", Code: "weak", Message: err.Error()})
	}
	if len(verr) > 0 {
		s.Setup.Restore(token) // nothing was created: the same token can be used again
		fail(w, verr)
		return
	}
	u, err := s.Store.CreateUser(r.Context(), in.Email, strings.TrimSpace(in.Name), hash, "admin")
	if err != nil {
		s.Setup.Restore(token) // nothing was created: the same token can be used again
		fail(w, err)
		return
	}
	if err := s.setSession(w, r, u); err != nil {
		fail(w, err)
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, u))
	s.audit(r, "setup.admin_created", u.Email, nil)
	writeJSON(w, 201, u)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !decode(w, r, &in) {
		return
	}
	if len(in.Email) > maxEmailLen || len(in.Password) > maxPasswordInput {
		writeErr(w, http.StatusBadRequest, "bad_request", "email or password is too long")
		return
	}
	ip := clientIP(r)
	if blocked, wait := s.Limiter.Blocked(ip); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many failed logins, try again later")
		return
	}
	acct := s.accountKey(r, in.Email) // a known browser counts on its own (#142)
	if blocked, wait := s.AcctLimiter.Blocked(acct); blocked {
		// attempts on a locked account count against the address too, so they cannot
		// go on (and fill the audit log) without limit
		s.Limiter.Fail(ip)
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		s.audit(r, "auth.login_locked", strings.ToLower(strings.TrimSpace(in.Email)), nil)
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "this account is temporarily locked after repeated failures")
		return
	}
	u, err := s.Store.UserByEmail(r.Context(), strings.TrimSpace(in.Email))
	hash := ""
	if err == nil && !u.Disabled {
		hash = u.PasswordHash()
	}
	// Checks run a few at a time, and the limits are looked at again once this one has
	// its turn: a burst of parallel sign-ins can neither get past the limits before the
	// first failure is recorded nor keep every core busy hashing.
	if !enterPasswordCheck(r.Context()) {
		w.Header().Set("Retry-After", "5")
		writeErr(w, http.StatusServiceUnavailable, "busy", "too many sign-ins in progress, try again shortly")
		return
	}
	ipBlocked, _ := s.Limiter.Blocked(ip)
	acctBlocked, _ := s.AcctLimiter.Blocked(acct)
	if ipBlocked || acctBlocked {
		leavePasswordCheck()
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many failed logins, try again later")
		return
	}
	pwOK := auth.CheckPasswordOrDummy(hash, in.Password)
	if !pwOK {
		s.Limiter.Fail(ip)
		s.AcctLimiter.Fail(acct)
	}
	leavePasswordCheck()
	if !pwOK {
		s.audit(r, "auth.login_failed", strings.ToLower(strings.TrimSpace(in.Email)), nil)
		writeErr(w, http.StatusUnauthorized, "invalid_credentials", "invalid email or password")
		return
	}
	if u.MFAEnabled {
		// Password verified; the session is only issued after the second factor.
		writeJSON(w, 200, map[string]any{"mfa_required": true, "mfa_token": s.MFA.Start(u.ID)})
		return
	}
	s.Limiter.Reset(ip)
	s.AcctLimiter.Reset(acct) // earlier failures no longer count against the account
	if err := s.setSession(w, r, u); err != nil {
		fail(w, err)
		return
	}
	s.rememberDevice(w, r, u.Email)
	_ = s.Store.TouchLogin(r.Context(), u.ID)
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, u))
	s.audit(r, "auth.login", u.Email, nil)
	writeJSON(w, 200, u)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.SessionCookie); err == nil {
		_ = s.Store.DeleteSession(r.Context(), auth.TokenHash(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: auth.SessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: s.secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	s.audit(r, "auth.logout", userFrom(r).Email, nil)
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, userFrom(r)) }

func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decode(w, r, &in) {
		return
	}
	u := userFrom(r)
	ip, acct, ok := s.passwordCheckAllowed(w, r, u)
	if !ok {
		return
	}
	if !checkPasswordInput(u.PasswordHash(), in.Current) {
		s.Limiter.Fail(ip)
		s.AcctLimiter.Fail(acct)
		s.audit(r, "auth.password_change_failed", u.Email, nil)
		writeErr(w, http.StatusForbidden, "invalid_credentials", "current password is incorrect")
		return
	}
	s.AcctLimiter.Reset(acct)
	hash, err := auth.HashPassword(in.New)
	if err != nil {
		fail(w, validate.Errors{{Field: "new", Code: "weak", Message: err.Error()}})
		return
	}
	ctx := r.Context()
	// One transaction: the new password never takes effect while the other sessions or
	// the API tokens survive (sign out everywhere else; tokens the user created end too).
	var revoked int64
	if err := s.Store.WithTx(ctx, func(tx *store.Store) error {
		if err := tx.UpdatePassword(ctx, u.ID, hash); err != nil {
			return err
		}
		if err := tx.DeleteUserSessions(ctx, u.ID); err != nil {
			return err
		}
		n, err := tx.DeleteUserAPITokens(ctx, u.ID)
		revoked = n
		return err
	}); err != nil {
		fail(w, err)
		return
	}
	var detail any
	if revoked > 0 {
		detail = map[string]any{"tokens_revoked": revoked}
	}
	if err := s.setSession(w, r, u); err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "auth.password_changed", u.Email, detail)
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

// Input limits for sign-in requests (checked before anything else).
const (
	maxEmailLen      = 254  // RFC 5321 path limit
	maxPasswordInput = 1024 // stored passwords are at most 72 bytes (bcrypt)
)

// checkPasswordInput is auth.CheckPassword for request input of any length. It waits
// for a turn like the sign-in does (a check that gets none counts as wrong).
func checkPasswordInput(hash, pw string) bool {
	if len(pw) > maxPasswordInput || !enterPasswordCheck(context.Background()) {
		return false
	}
	defer leavePasswordCheck()
	return auth.CheckPassword(hash, pw)
}

// passwordGate bounds how many password hashes are compared at once: one comparison
// takes a few hundred milliseconds of CPU, so without a bound a burst of sign-ins
// starves the console and deployments.
var passwordGate = make(chan struct{}, max(2, runtime.NumCPU()))

// passwordGateWait is how long a check waits for its turn.
const passwordGateWait = 5 * time.Second

func enterPasswordCheck(ctx context.Context) bool {
	select {
	case passwordGate <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(passwordGateWait)
	defer t.Stop()
	select {
	case passwordGate <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	case <-t.C:
		return false
	}
}

func leavePasswordCheck() { <-passwordGate }

// passwordCheckAllowed applies the sign-in limits (per address and per account) to a
// password check by a signed-in user; it writes the 429 response when blocked.
func (s *Server) passwordCheckAllowed(w http.ResponseWriter, r *http.Request, u *store.User) (ip, acct string, ok bool) {
	ip, acct = clientIP(r), s.accountKey(r, u.Email)
	for _, l := range []struct {
		lim *auth.Limiter
		key string
	}{{s.Limiter, ip}, {s.AcctLimiter, acct}} {
		if blocked, wait := l.lim.Blocked(l.key); blocked {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many failed attempts, try again later")
			return ip, acct, false
		}
	}
	return ip, acct, true
}

// PurgeLoop removes expired sessions and old audit entries periodically.
func (s *Server) PurgeLoop(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		s.purge(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) purge(ctx context.Context) {
	_ = s.Store.PurgeExpiredSessions(ctx)
	if n, err := s.Store.PruneAudit(ctx, time.Now().Add(-store.AuditRetention), store.AuditMaxRows); err != nil {
		slog.Error("audit log pruning failed", "err", err)
	} else if n > 0 {
		slog.Info("audit log pruned", "removed", n)
	}
}

var roomNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// previewWaitPage serves the visitor waiting page in preview mode (sample
// numbers, no polling) so operators can see it without a real queue.
func (s *Server) previewWaitPage(w http.ResponseWriter, r *http.Request) {
	if !roomNameRe.MatchString(r.PathValue("room")) {
		http.NotFound(w, r)
		return
	}
	if r.URL.Query().Get("preview") != "1" {
		q := r.URL.Query()
		q.Set("preview", "1")
		http.Redirect(w, r, r.URL.Path+"?"+q.Encode(), http.StatusFound)
		return
	}
	page, err := os.ReadFile(filepath.Join(s.Paths.HTMLDir, "wait.html"))
	if err != nil {
		http.Error(w, "waiting page not found", http.StatusNotFound)
		return
	}
	// The page is self-contained (inline style/script); relax CSP for this route only.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'; base-uri 'none'")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(page)
}
