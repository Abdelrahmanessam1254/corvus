package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"corvus/control/internal/compiler"
	"corvus/control/internal/hints"
	"corvus/control/internal/netcfg"
	"corvus/control/internal/store"
	"corvus/control/internal/traffic"
	"corvus/control/internal/validate"
)

// ------------------------------------------------------------------ rate limits

type rateLimitInput struct {
	Name              string   `json:"name"`
	RequestsPerSecond int      `json:"requests_per_second"`
	RequestsPerMinute int      `json:"requests_per_minute"` // > 0: per minute instead
	Burst             int      `json:"burst"`
	BurstMode         string   `json:"burst_mode"` // nodelay (default) | delay
	BurstDelay        int      `json:"burst_delay"`
	MaxConnections    int      `json:"max_connections"`
	StatusCode        int      `json:"status_code"`
	DryRun            bool     `json:"dry_run"`
	ExemptCIDRs       []string `json:"exempt_cidrs"`
	Enabled           *bool    `json:"enabled"`
}

func (in rateLimitInput) build(r *store.RateLimit) error {
	r.Name, r.RequestsPerSecond, r.Burst, r.MaxConnections = in.Name, in.RequestsPerSecond, in.Burst, in.MaxConnections
	r.RequestsPerMinute, r.BurstMode, r.BurstDelay = in.RequestsPerMinute, in.BurstMode, in.BurstDelay
	r.StatusCode, r.DryRun = in.StatusCode, in.DryRun
	r.Enabled = in.Enabled == nil || *in.Enabled
	cidrs, err := netcfg.NormalizeTrustedCIDRs(in.ExemptCIDRs)
	if err != nil {
		return validate.Errors{{Field: "exempt_cidrs", Code: "invalid", Message: err.Error()}}
	}
	r.ExemptCIDRs = cidrs
	return validate.RateLimit(r)
}

func (s *Server) listRateLimits(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListRateLimits(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) createRateLimit(w http.ResponseWriter, r *http.Request) {
	var in rateLimitInput
	if !decode(w, r, &in) {
		return
	}
	rl := &store.RateLimit{}
	v, err := s.Deployer.Apply(r.Context(), userID(r), "create rate limit "+in.Name, func(tx *store.Store) error {
		if err := in.build(rl); err != nil {
			return err
		}
		if err := tx.SaveRateLimit(r.Context(), rl); err != nil {
			if store.IsUnique(err) {
				return validate.Errors{{Field: "name", Code: "duplicate", Message: "a policy with this name already exists"}}
			}
			return err
		}
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "rate_limit.create", fmt.Sprintf("rate_limit:%d", rl.ID), rl)
	writeJSON(w, 201, map[string]any{"rate_limit": rl, "version": v})
}

func (s *Server) updateRateLimit(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in rateLimitInput
	if !decode(w, r, &in) {
		return
	}
	var before, rl *store.RateLimit
	v, err := s.Deployer.Apply(r.Context(), userID(r), fmt.Sprintf("update rate limit #%d", id), func(tx *store.Store) error {
		var err error
		if before, err = tx.RateLimitByID(r.Context(), id); err != nil {
			return err
		}
		cp := *before
		rl = &cp
		if err := in.build(rl); err != nil {
			return err
		}
		if err := tx.SaveRateLimit(r.Context(), rl); err != nil {
			return err
		}
		return rateLimitHostsCompatible(r.Context(), tx, id)
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "rate_limit.update", fmt.Sprintf("rate_limit:%d", id), map[string]any{"before": before, "after": rl})
	writeJSON(w, 200, map[string]any{"rate_limit": rl, "version": v})
}

// rateLimitHostsCompatible checks, after policy id changed, that every proxy host using it
// together with other policies (its own and its path policies) can still render them:
// they must share one status code and observe mode (validate.RateLimitsCompatible).
// Without this check the change would only fail when the configuration is rendered.
func rateLimitHostsCompatible(ctx context.Context, tx *store.Store, id int64) error {
	hosts, err := tx.ListProxyHosts(ctx)
	if err != nil {
		return err
	}
	byID := map[int64]*store.RateLimit{}
	policy := func(pid int64) (*store.RateLimit, error) {
		if rl, ok := byID[pid]; ok {
			return rl, nil
		}
		rl, err := tx.RateLimitByID(ctx, pid)
		if errors.Is(err, store.ErrNotFound) {
			rl, err = nil, nil
		}
		if err != nil {
			return nil, err
		}
		byID[pid] = rl
		return rl, nil
	}
	for i := range hosts {
		h := &hosts[i]
		ids := []int64{}
		if h.RateLimitID != nil {
			ids = append(ids, *h.RateLimitID)
		}
		for _, p := range h.RateLimitPaths {
			ids = append(ids, p.RateLimitID)
		}
		if !slices.Contains(ids, id) {
			continue
		}
		var list []*store.RateLimit
		for _, pid := range ids {
			rl, err := policy(pid)
			if err != nil {
				return err
			}
			if rl != nil && rl.Enabled {
				list = append(list, rl)
			}
		}
		if err := validate.RateLimitsCompatible(list); err != nil {
			name := fmt.Sprintf("#%d", h.ID)
			if len(h.Domains) > 0 {
				name = h.Domains[0]
			}
			return validate.Errors{{Field: "status_code", Code: "incompatible", Message: fmt.Sprintf("proxy host %s: %s", name, err.Error())}}
		}
	}
	return nil
}

func (s *Server) deleteRateLimit(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var before *store.RateLimit
	v, err := s.Deployer.Apply(r.Context(), userID(r), fmt.Sprintf("delete rate limit #%d", id), func(tx *store.Store) error {
		var err error
		if before, err = tx.RateLimitByID(r.Context(), id); err != nil {
			return err
		}
		if err := tx.DeleteRateLimit(r.Context(), id); err != nil {
			return conflictError{err.Error()}
		}
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "rate_limit.delete", fmt.Sprintf("rate_limit:%d", id), before)
	writeJSON(w, 200, map[string]any{"version": v})
}

// ------------------------------------------------------------------ access lists

type accessListInput struct {
	Name    string   `json:"name"`
	Satisfy string   `json:"satisfy"`
	Allow   []string `json:"allow"`
	Deny    []string `json:"deny"`
	Users   []struct {
		Username string `json:"username"`
		Password string `json:"password"`
	} `json:"users"`
}

func rules(field string, in []string) ([]string, error) {
	var cidrs []string
	out := []string{}
	for _, v := range in {
		if strings.EqualFold(strings.TrimSpace(v), "all") {
			out = append(out, "all")
		} else {
			cidrs = append(cidrs, v)
		}
	}
	n, err := netcfg.NormalizeCIDRs(cidrs)
	if err != nil {
		return nil, validate.Errors{{Field: field, Code: "invalid", Message: err.Error()}}
	}
	return append(n, out...), nil // "all" last so specific rules match first
}

// build fills a; existing users keep their hash when no new password is given.
func (in accessListInput) build(a *store.AccessList, existing []store.AccessListUser) error {
	// Basic-auth only: IP allow/deny are configured as security rules (§15).
	a.Name = in.Name
	old := map[string]string{}
	for _, u := range existing {
		old[u.Username] = u.PasswordHash
	}
	a.Users = nil
	for _, u := range in.Users {
		entry, err := basicAuthUserError(u.Username, u.Password, "users", old)
		if err != nil {
			return err
		}
		a.Users = append(a.Users, entry)
	}
	return validate.AccessList(a)
}

func (s *Server) listAccessLists(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListAccessLists(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) createAccessList(w http.ResponseWriter, r *http.Request) {
	var in accessListInput
	if !decode(w, r, &in) {
		return
	}
	a := &store.AccessList{}
	v, err := s.Deployer.Apply(r.Context(), userID(r), "create access list "+in.Name, func(tx *store.Store) error {
		if err := in.build(a, nil); err != nil {
			return err
		}
		if err := tx.SaveAccessList(r.Context(), a); err != nil {
			if store.IsUnique(err) {
				return validate.Errors{{Field: "name", Code: "duplicate", Message: "an access list with this name already exists"}}
			}
			return err
		}
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "access_list.create", fmt.Sprintf("access_list:%d", a.ID), a)
	writeJSON(w, 201, map[string]any{"access_list": a, "version": v})
}

func (s *Server) updateAccessList(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in accessListInput
	if !decode(w, r, &in) {
		return
	}
	var before, a *store.AccessList
	v, err := s.Deployer.Apply(r.Context(), userID(r), fmt.Sprintf("update access list #%d", id), func(tx *store.Store) error {
		var err error
		if before, err = tx.AccessListByID(r.Context(), id); err != nil {
			return err
		}
		a = &store.AccessList{ID: id, CreatedAt: before.CreatedAt}
		if err := in.build(a, before.Users); err != nil {
			return err
		}
		return tx.SaveAccessList(r.Context(), a)
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "access_list.update", fmt.Sprintf("access_list:%d", id), map[string]any{"before": before, "after": a})
	writeJSON(w, 200, map[string]any{"access_list": a, "version": v})
}

func (s *Server) deleteAccessList(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var before *store.AccessList
	v, err := s.Deployer.Apply(r.Context(), userID(r), fmt.Sprintf("delete access list #%d", id), func(tx *store.Store) error {
		var err error
		if before, err = tx.AccessListByID(r.Context(), id); err != nil {
			return err
		}
		if err := tx.DeleteAccessList(r.Context(), id); err != nil {
			return conflictError{err.Error()}
		}
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "access_list.delete", fmt.Sprintf("access_list:%d", id), before)
	writeJSON(w, 200, map[string]any{"version": v})
}

// ------------------------------------------------------------------ network settings

type networkView struct {
	store.NetworkSettings
	Cloudflare struct {
		IPv4      int        `json:"ipv4"`
		IPv6      int        `json:"ipv6"`
		UpdatedAt *time.Time `json:"updated_at,omitempty"`
		Source    string     `json:"source"`
	} `json:"cloudflare"`
	RealIPHeaders []string `json:"real_ip_headers"`
	// What the gateway was started with (read-only, from the environment): whether hosts
	// may use HTTP/3 (CORVUS_HTTP3) and the UDP port announced to browsers, and the
	// response compression algorithms offered (CORVUS_COMPRESSION).
	HTTP3 struct {
		Enabled bool `json:"enabled"`
		Port    int  `json:"port"`
	} `json:"http3"`
	Compression []string `json:"compression"`
}

func (s *Server) networkView(r *http.Request) (*networkView, error) {
	n, err := s.Store.Network(r.Context())
	if err != nil {
		return nil, err
	}
	v := &networkView{NetworkSettings: n, RealIPHeaders: validate.RealIPHeaders}
	v.HTTP3.Enabled, v.HTTP3.Port = s.Paths.HTTP3, s.Paths.AltSvcPort()
	v.Compression = s.Paths.Compression
	if v.Compression == nil {
		v.Compression = compiler.DefaultCompression()
	}
	cf := netcfg.Cloudflare(r.Context(), s.Store)
	v.Cloudflare.IPv4, v.Cloudflare.IPv6, v.Cloudflare.Source = len(cf.IPv4), len(cf.IPv6), cf.Source
	if !cf.UpdatedAt.IsZero() {
		v.Cloudflare.UpdatedAt = &cf.UpdatedAt
	}
	return v, nil
}

func (s *Server) getNetwork(w http.ResponseWriter, r *http.Request) {
	v, err := s.networkView(r)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, 200, v)
}

func (s *Server) putNetwork(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TrustedProxies []string  `json:"trusted_proxies"`
		RealIPHeader   string    `json:"real_ip_header"`
		MaskIPs        *bool     `json:"mask_ips"`
		AdminAllow     *[]string `json:"admin_allow"`
		// omitted = unchanged (also each field inside)
		ProxyProtocol *struct {
			Enabled   *bool     `json:"enabled"`
			HTTPPort  int       `json:"http_port"`
			HTTPSPort int       `json:"https_port"`
			Trusted   *[]string `json:"trusted"`
		} `json:"proxy_protocol"`
	}
	if !decode(w, r, &in) {
		return
	}
	var allow []string
	if in.AdminAllow != nil {
		var err error
		if allow, err = checkAdminAllow(r, *in.AdminAllow); err != nil {
			fail(w, err)
			return
		}
	}
	var before store.NetworkSettings
	ver, err := s.Deployer.Apply(r.Context(), userID(r), "update network settings", func(tx *store.Store) error {
		var err error
		if before, err = tx.Network(r.Context()); err != nil {
			return err
		}
		n := before
		if n.TrustedProxies, err = netcfg.NormalizeTrustedCIDRs(in.TrustedProxies); err != nil {
			return validate.Errors{{Field: "trusted_proxies", Code: "invalid", Message: err.Error()}}
		}
		if in.RealIPHeader != "" {
			if !validate.RealIPHeader(in.RealIPHeader) {
				return validate.Errors{{Field: "real_ip_header", Code: "invalid", Message: "unsupported header"}}
			}
			n.RealIPHeader = in.RealIPHeader
		}
		if in.MaskIPs != nil {
			n.MaskIPs = *in.MaskIPs
		}
		if in.AdminAllow != nil {
			n.AdminAllow = allow
		}
		if pp := in.ProxyProtocol; pp != nil {
			// Merged with the stored settings: omitted fields (and ports 0) are unchanged.
			if pp.Enabled != nil {
				n.ProxyProtocol.Enabled = *pp.Enabled
			}
			if pp.HTTPPort != 0 {
				n.ProxyProtocol.HTTPPort = pp.HTTPPort
			}
			if pp.HTTPSPort != 0 {
				n.ProxyProtocol.HTTPSPort = pp.HTTPSPort
			}
			if pp.Trusted != nil {
				list, err := netcfg.NormalizeTrustedCIDRs(*pp.Trusted)
				if err != nil {
					return validate.Errors{{Field: "proxy_protocol.trusted", Code: "invalid", Message: err.Error()}}
				}
				n.ProxyProtocol.Trusted = list
			}
			streams, err := tx.ListStreams(r.Context())
			if err != nil {
				return err
			}
			if err := compiler.CheckProxyProtocol(s.Paths, n.ProxyProtocol, streams).OrNil(); err != nil {
				return err
			}
		}
		return tx.SetNetwork(r.Context(), n)
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.invalidateAllow()
	s.audit(r, "network.update", "settings:network", map[string]any{"before": before, "after": in})
	v, _ := s.networkView(r)
	writeJSON(w, 200, map[string]any{"network": v, "version": ver})
}

func (s *Server) refreshCloudflare(w http.ResponseWriter, r *http.Request) {
	extendDeadlines(w, 2*time.Minute) // download plus deploy
	cf, err := netcfg.FetchCloudflare(r.Context())
	if err != nil {
		writeErrHint(w, http.StatusBadGateway, "fetch_failed", "could not download Cloudflare IP ranges: "+err.Error(), hints.Net(err.Error()))
		return
	}
	ver, err := s.Deployer.Apply(r.Context(), userID(r), "refresh Cloudflare IP ranges", func(tx *store.Store) error {
		return tx.SetCloudflareIPs(r.Context(), cf)
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "network.cloudflare_refresh", "settings:network", map[string]int{"ipv4": len(cf.IPv4), "ipv6": len(cf.IPv6)})
	v, _ := s.networkView(r)
	writeJSON(w, 200, map[string]any{"network": v, "version": ver})
}

// ------------------------------------------------------------------ traffic

func (s *Server) trafficSummary(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	writeJSON(w, 200, s.Traffic.Summary(q.Get("range"), q.Get("host"), time.Now()))
}

func (s *Server) trafficTimeseries(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	step, pts := s.Traffic.Timeseries(q.Get("range"), q.Get("host"), time.Now())
	writeJSON(w, 200, map[string]any{"step_s": step, "points": pts})
}

func (s *Server) trafficHosts(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Traffic.Hosts(r.URL.Query().Get("range"), time.Now()))
}

func (s *Server) trafficTopPaths(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	writeJSON(w, 200, s.Traffic.TopPaths(q.Get("range"), q.Get("host"), limit, time.Now()))
}

func (s *Server) trafficEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	writeJSON(w, 200, s.Traffic.Events(q.Get("kind"), limit))
}

func (s *Server) trafficLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	items := s.Traffic.Logs(traffic.LogQuery{Host: q.Get("host"), Status: q.Get("status"), Q: q.Get("q"), Limit: limit})
	stamp := time.Now().UTC().Format("20060102-150405")
	switch q.Get("format") {
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="corvus-logs-`+stamp+`.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"time", "host", "method", "path", "status", "rt_ms", "bytes", "ip", "waitroom", "rule", "user_agent",
			"referrer", "utm_source", "utm_medium", "utm_campaign"})
		for _, l := range items {
			_ = cw.Write([]string{traffic.TimeOf(l.TS).UTC().Format(time.RFC3339Nano), l.Host, l.Method, csvSafe(l.Path),
				strconv.Itoa(l.Status), strconv.FormatFloat(l.RTms, 'f', 1, 64), strconv.FormatInt(l.Bytes, 10), l.IP, l.WR, l.Rule, csvSafe(l.UA),
				csvSafe(l.Ref), csvSafe(l.UTMSrc), csvSafe(l.UTMMed), csvSafe(l.UTMCmp)})
		}
		cw.Flush()
	case "combined":
		// nginx "combined" format for log analysers (GoAccess etc.), oldest first
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="corvus-logs-`+stamp+`.log"`)
		var b []byte
		for i := len(items) - 1; i >= 0; i-- {
			b = traffic.AppendCombined(b, &items[i])
		}
		_, _ = w.Write(b)
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="corvus-logs-`+stamp+`.json"`)
		_ = json.NewEncoder(w).Encode(items)
	default:
		writeJSON(w, 200, map[string]any{"items": items})
	}
	// Exports always; viewing at most once per user every 10 minutes (the console polls
	// the logs every few seconds while the tab is open).
	if q.Get("format") != "" || s.firstLogView(r) {
		s.audit(r, "traffic.logs_viewed", q.Get("host"), map[string]string{"format": q.Get("format"), "status": q.Get("status"), "q": q.Get("q")})
	}
}

var logViews sync.Map // user id → time of the last audited log view

// refLookupBudget bounds the search of the request log files for a request id.
var refLookupBudget = 5 * time.Second

// trafficLogRef finds a request by the reference a block or challenge page showed
// ($request_id): the recent log buffer first, then the stored request log of the day of
// t (unix seconds, default now) and the days around it. 404 when it is in neither, 504
// when the search of the files ran out of time.
func (s *Server) trafficLogRef(w http.ResponseWriter, r *http.Request) {
	rid := strings.ToLower(strings.TrimSpace(r.PathValue("rid")))
	if !traffic.IsRequestID(rid) {
		writeErr(w, 400, "invalid", "a request reference is 32 hexadecimal digits")
		return
	}
	s.audit(r, "traffic.logs_viewed", "", map[string]string{"ref": rid})
	if l, ok := s.Traffic.FindRequest(rid); ok {
		writeJSON(w, 200, map[string]any{"item": l, "source": "recent"})
		return
	}
	if s.History == nil {
		writeErr(w, 404, "not_found", "no request with this reference in the recent log")
		return
	}
	at := time.Now()
	if v := r.URL.Query().Get("t"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			writeErr(w, 400, "invalid", "t: unix time in seconds")
			return
		}
		at = time.Unix(n, 0)
	}
	ctx, cancel := context.WithTimeout(r.Context(), refLookupBudget)
	defer cancel()
	rec, err := s.History.FindRequest(ctx, rid, at)
	switch {
	case err == nil && rec != nil:
		l := rec.Line()
		if s.Traffic.MaskIPs != nil && s.Traffic.MaskIPs() {
			l.IP = traffic.MaskIP(l.IP)
		}
		writeJSON(w, 200, map[string]any{"item": l, "source": "history"})
	case errors.Is(err, context.DeadlineExceeded):
		writeErr(w, 504, "timeout", "the request log search took too long; give the time of the request")
	default:
		writeErr(w, 404, "not_found", "no request with this reference in the request log of that day")
	}
}

func (s *Server) firstLogView(r *http.Request) bool {
	id := userFrom(r).ID
	now := time.Now()
	if last, ok := logViews.Load(id); ok && now.Sub(last.(time.Time)) < 10*time.Minute {
		return false
	}
	logViews.Store(id, now)
	return true
}

// csvSafe neutralizes spreadsheet formula injection in attacker-controlled fields.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}
