package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"corvus/control/internal/certs"
	"corvus/control/internal/deploy"
	"corvus/control/internal/live"
	"corvus/control/internal/store"
	"corvus/control/internal/validate"
)

// ------------------------------------------------------------------ overview

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	hosts, err := s.Store.ListProxyHosts(ctx)
	if err != nil {
		fail(w, err)
		return
	}
	rooms, err := s.Store.ListWaitrooms(ctx)
	if err != nil {
		fail(w, err)
		return
	}
	certList, err := s.Store.ListCertificates(ctx)
	if err != nil {
		fail(w, err)
		return
	}
	enabled := 0
	for _, h := range hosts {
		if h.Enabled {
			enabled++
		}
	}
	liveRooms := make([]live.Stats, 0, len(rooms))
	for _, wr := range rooms {
		liveRooms = append(liveRooms, s.Live.Room(ctx, wr))
	}
	active, _ := s.Store.ActiveVersion(ctx)
	dirty, _ := s.Deployer.Dirty(ctx)
	expiring := 0
	for _, c := range certList {
		if c.Status == "valid" && time.Until(c.NotAfter) < 30*24*time.Hour {
			expiring++
		}
	}
	var tr any
	if s.Traffic != nil {
		sum := s.Traffic.Summary("15m", "", time.Now())
		tr = sum
	}
	gw := map[string]any{"running": false}
	if s.Gateway != nil {
		running, since := s.Gateway()
		gw["running"] = running
		if running {
			gw["uptime_s"] = int64(time.Since(since).Seconds())
		} else if s.GatewayProblem != nil {
			if p := s.GatewayProblem(); p != "" {
				gw["error"] = p // e.g. "bind() to 0.0.0.0:8443 failed (98: Address already in use)"
			}
		}
	}
	if s.Traffic != nil {
		// access log records the gateway could not deliver: their security events were
		// not counted (automatic bans, alerts)
		recent, total := s.Traffic.GatewayLogDrops(time.Hour, time.Now())
		gw["log_dropped_1h"], gw["log_dropped_total"] = recent, total
	}
	// "redis" is reachability; "redis_scripting" is false when the store answers but
	// refuses scripts (then no access queue queues) and "redis_error" is its reply
	redisUp, scriptErr := s.Live.Ping(ctx), ""
	if redisUp {
		scriptErr = s.Live.ScriptError(ctx)
	}
	out := map[string]any{
		"proxy_hosts": len(hosts), "proxy_hosts_enabled": enabled,
		"waitrooms": len(rooms), "certificates": len(certList), "certificates_expiring": expiring,
		"active_version": active, "dirty": dirty, "gateway": gw, "traffic": tr,
		"redis": redisUp, "redis_scripting": redisUp && scriptErr == "", "rooms": liveRooms, "version": s.Version,
		"update": s.Updates.Available(), // newer release, or null
	}
	if scriptErr != "" {
		out["redis_error"] = scriptErr
	}
	writeJSON(w, 200, out)
}

// ------------------------------------------------------------------ proxy hosts

type proxyHostInput struct {
	Domains       []string `json:"domains"`
	ForwardScheme string   `json:"forward_scheme"`
	ForwardHost   string   `json:"forward_host"`
	ForwardPort   int      `json:"forward_port"`
	Websocket     bool     `json:"websocket"`
	CertificateID *int64   `json:"certificate_id"`
	SSLForced     bool     `json:"ssl_forced"`
	HTTP2         *bool    `json:"http2"`
	// HTTP/3 (QUIC) as well; needs a certificate. Omitted = unchanged (new hosts: off).
	HTTP3          *bool  `json:"http3"`
	WaitroomID     *int64 `json:"waitroom_id"`
	WaitroomPath   string `json:"waitroom_path"`
	AdvancedConfig string `json:"advanced_config"`
	Enabled        *bool  `json:"enabled"`
	ClientIP       string `json:"client_ip"`
	RateLimitID    *int64 `json:"rate_limit_id"`
	// Further policies for path prefixes; omitted = unchanged (new hosts: none).
	RateLimitPaths *[]store.RateLimitPath `json:"rate_limit_paths"`
	AccessListID   *int64                 `json:"access_list_id"`
	BlockExploits  bool                   `json:"block_exploits"`
	BodyInspection string                 `json:"body_inspection"`
	BodyMaxKB      int                    `json:"body_max_kb"`
	// Bodies above body_max_kb (pass | block, block applies with body inspection in block
	// mode) and the upload paths that let them pass; omitted = unchanged (new hosts:
	// block, no paths).
	BodyOversize          *string   `json:"body_oversize"`
	BodyOversizePassPaths *[]string `json:"body_oversize_pass"`
	// Attack-pattern categories not blocked; omitted = unchanged (new hosts: none).
	ExploitExempt *[]store.ExploitExemption `json:"exploit_exempt"`

	SecurityHeaders string `json:"security_headers"` // off | basic | strict
	// Under attack mode; omitted = unchanged (new hosts: off, default parameters).
	UnderAttack       *string                  `json:"under_attack"`
	UnderAttackConfig *store.UnderAttackConfig `json:"under_attack_config"`
	// Requests that claim a verified bot from outside its networks: off | log |
	// challenge | block; omitted = unchanged (new hosts: off).
	FakeBots *string `json:"fake_bots"`
	// Custom locations; omitted = unchanged (new hosts: none), [] removes them all.
	Locations *[]store.Location `json:"locations"`
	// Additional backends (round-robin with forward_host/forward_port, which stay the
	// first one); omitted = unchanged (new hosts: none), [] leaves a single target.
	ExtraTargets *[]store.Target `json:"extra_targets"`
	// Content mode ("forward" | "page") and the page; omitted = unchanged (new hosts:
	// forward). forward_host/forward_port are required only in forward mode.
	Content *string    `json:"content"`
	Page    *pageInput `json:"page"`

	MaxUploadMB      *int  `json:"max_upload_mb"`      // null = global default (100 MB), 0 = unlimited
	UpstreamTimeoutS *int  `json:"upstream_timeout_s"` // null = default (60 s); WebSocket hosts at least 1 h
	Gzip             *bool `json:"gzip"`               // omitted = on

	Notes *string `json:"notes"` // omitted = unchanged

	// Login page in front of the host (#294); omitted = unchanged (new hosts: none).
	Login *loginInput `json:"login"`

	// Certificate check for HTTPS backends; omitted = unchanged (new hosts: verify
	// against the system CAs, the forward host as the expected name).
	BackendTLS *store.BackendTLS `json:"backend_tls"`

	// BasicAuth edits the host's password protection; when present it replaces access_list_id.
	BasicAuth      *basicAuthInput `json:"basic_auth"`
	BasicAuthUsers []string        `json:"basic_auth_users"` // read-only; accepted and ignored
	// CertificateRequest orders a new ACME certificate for the host's domains
	// (NPM's "Request a new SSL Certificate"); it replaces certificate_id.
	CertificateRequest *certRequest `json:"certificate_request"`
}

// orderCertificate creates a pending ACME certificate for domains inside tx (and the
// DNS credential entered with it, which is returned when one was created).
func (s *Server) orderCertificate(r *http.Request, tx *store.Store, hostDomains []string, req *certRequest) (*store.Certificate, *store.DNSCredential, error) {
	if s.ACME == nil {
		return nil, nil, validate.Errors{{Field: "certificate_request", Code: "unavailable", Message: "ACME is not available"}}
	}
	o, errs := s.buildACME(r.Context(), tx, hostDomains, *req, "certificate_request.")
	if len(errs) > 0 {
		return nil, nil, errs
	}
	return s.createACMECertificate(r.Context(), tx, "", o)
}

func (in proxyHostInput) apply(h *store.ProxyHost) {
	h.Domains, h.ForwardScheme, h.ForwardHost, h.ForwardPort = in.Domains, in.ForwardScheme, in.ForwardHost, in.ForwardPort
	h.Websocket, h.CertificateID, h.SSLForced = in.Websocket, in.CertificateID, in.SSLForced
	h.WaitroomID, h.WaitroomPath, h.AdvancedConfig = in.WaitroomID, in.WaitroomPath, in.AdvancedConfig
	h.HTTP2 = in.HTTP2 == nil || *in.HTTP2
	h.Enabled = in.Enabled == nil || *in.Enabled
	h.Gzip = in.Gzip == nil || *in.Gzip
	h.MaxUploadMB, h.UpstreamTimeoutS = in.MaxUploadMB, in.UpstreamTimeoutS
	h.ClientIP, h.RateLimitID, h.AccessListID, h.BlockExploits = in.ClientIP, in.RateLimitID, in.AccessListID, in.BlockExploits
	h.BodyInspection, h.BodyMaxKB, h.SecurityHeaders = in.BodyInspection, in.BodyMaxKB, in.SecurityHeaders
	if in.BodyOversize != nil {
		h.BodyOversize = *in.BodyOversize
	}
	if in.BodyOversizePassPaths != nil {
		h.BodyOversizePassPaths = *in.BodyOversizePassPaths
	}
	if in.ExploitExempt != nil {
		h.ExploitExempt = *in.ExploitExempt
	}
	if in.UnderAttack != nil {
		h.UnderAttack = *in.UnderAttack
	}
	if in.UnderAttackConfig != nil {
		h.UnderAttackConfig = *in.UnderAttackConfig
	}
	if in.FakeBots != nil {
		h.FakeBots = *in.FakeBots
	}
	if in.HTTP3 != nil {
		h.HTTP3 = *in.HTTP3
	}
	if in.Locations != nil {
		h.Locations = *in.Locations
	}
	if in.RateLimitPaths != nil {
		h.RateLimitPaths = *in.RateLimitPaths
	}
	if in.ExtraTargets != nil {
		h.ExtraTargets = *in.ExtraTargets
	}
	if in.Content != nil {
		h.Content = *in.Content
	}
	if in.Page != nil {
		in.Page.apply(&h.Page)
	}
	if in.Notes != nil {
		h.Notes = *in.Notes
	}
	if in.BackendTLS != nil {
		h.BackendTLS = *in.BackendTLS
	}
}

// pageInput is a host's page in a request. html omitted (or null) keeps the stored HTML:
// the host list leaves it out, so a client that saves a host it read from the list
// never wipes it. html_bytes is read-only and ignored.
type pageInput struct {
	Template  string  `json:"template"`
	Status    int     `json:"status"`
	Title     string  `json:"title"`
	Message   string  `json:"message"`
	HTML      *string `json:"html"`
	HTMLBytes *int    `json:"html_bytes"`
}

func (in pageInput) apply(p *store.StaticPage) {
	html := p.HTML
	if in.HTML != nil {
		html = *in.HTML
	}
	*p = store.StaticPage{Template: in.Template, Status: in.Status, Title: in.Title, Message: in.Message, HTML: html, HTMLBytes: len(html)}
}

// listHosts strips custom page HTML from a host list (up to 256 KB per host, polled by
// the console); page.html_bytes still tells its size.
func listHosts(list []store.ProxyHost) {
	for i := range list {
		list[i].Page.HTMLBytes = len(list[i].Page.HTML)
		list[i].Page.HTML = ""
	}
}

// auditHost is a proxy host as recorded in the audit log: a custom page's HTML (up to
// 256 KB) is replaced by its size.
func auditHost(h *store.ProxyHost) any {
	if h == nil || h.Page.HTML == "" {
		return h
	}
	c := *h
	c.Page.HTML = fmt.Sprintf("(%d bytes)", len(h.Page.HTML))
	return &c
}

// checkProxyHost validates a host against the rest of the configuration (inside the tx).
func checkProxyHost(r *http.Request, tx *store.Store, h *store.ProxyHost) error {
	if err := validate.ProxyHost(h); err != nil {
		return err
	}
	ctx := r.Context()
	var errs validate.Errors
	if h.CertificateID != nil {
		// A pending/failed certificate is allowed: the host serves HTTP until it is issued.
		if _, err := tx.CertificateByID(ctx, *h.CertificateID); err != nil {
			errs = append(errs, validate.FieldError{Field: "certificate_id", Code: "not_found", Message: "certificate does not exist"})
		}
	}
	if h.WaitroomID != nil {
		if _, err := tx.WaitroomByID(ctx, *h.WaitroomID); err != nil {
			errs = append(errs, validate.FieldError{Field: "waitroom_id", Code: "not_found", Message: "access queue does not exist"})
		}
	}
	var limits []*store.RateLimit // enabled policies used together on the host
	if h.RateLimitID != nil {
		rl, err := tx.RateLimitByID(ctx, *h.RateLimitID)
		if err != nil {
			errs = append(errs, validate.FieldError{Field: "rate_limit_id", Code: "not_found", Message: "rate limit policy does not exist"})
		} else if rl.Enabled {
			limits = append(limits, rl)
		}
	}
	for i, p := range h.RateLimitPaths {
		rl, err := tx.RateLimitByID(ctx, p.RateLimitID)
		if err != nil {
			errs = append(errs, validate.FieldError{Field: fmt.Sprintf("rate_limit_paths[%d].rate_limit_id", i), Code: "not_found", Message: "rate limit policy does not exist"})
			continue
		}
		if rl.Enabled {
			limits = append(limits, rl)
			if err := validate.RateLimitsCompatible(limits); err != nil {
				errs = append(errs, validate.FieldError{Field: fmt.Sprintf("rate_limit_paths[%d].rate_limit_id", i), Code: "incompatible", Message: err.Error()})
				limits = limits[:len(limits)-1]
			}
		}
	}
	if h.AccessListID != nil {
		if _, err := tx.AccessListByID(ctx, *h.AccessListID); err != nil {
			errs = append(errs, validate.FieldError{Field: "access_list_id", Code: "not_found", Message: "access list does not exist"})
		}
	}
	if h.ClientIP == "trusted_proxies" {
		if n, err := tx.Network(ctx); err == nil && len(n.TrustedProxies) == 0 {
			errs = append(errs, validate.FieldError{Field: "client_ip", Code: "no_trusted_proxies", Message: "configure trusted proxies in network settings first"})
		}
	}
	dup, err := domainConflicts(ctx, tx, h.Domains, h.ID, 0)
	if err != nil {
		return err
	}
	return append(errs, dup...).OrNil()
}

// domainConflicts reports domains already used by another proxy host or redirection
// host (skipProxy / skipRedirect: the host being edited, 0 = none).
func domainConflicts(ctx context.Context, tx *store.Store, domains []string, skipProxy, skipRedirect int64) (validate.Errors, error) {
	mine := map[string]bool{}
	for _, d := range domains {
		mine[d] = true
	}
	var errs validate.Errors
	dup := func(d, kind string, id int64) {
		errs = append(errs, validate.FieldError{Field: "domains", Code: "duplicate", Message: fmt.Sprintf("%s is already used by %s #%d", d, kind, id)})
	}
	proxies, err := tx.ListProxyHosts(ctx)
	if err != nil {
		return nil, err
	}
	for _, o := range proxies {
		if o.ID == skipProxy {
			continue
		}
		for _, d := range o.Domains {
			if mine[d] {
				dup(d, "proxy host", o.ID)
			}
		}
	}
	redirects, err := tx.ListRedirectionHosts(ctx)
	if err != nil {
		return nil, err
	}
	for _, o := range redirects {
		if o.ID == skipRedirect {
			continue
		}
		for _, d := range o.Domains {
			if mine[d] {
				dup(d, "redirection host", o.ID)
			}
		}
	}
	return errs, nil
}

func (s *Server) listProxyHosts(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListProxyHosts(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	s.withAuthUsers(r.Context(), list)
	withBotDefaults(list)
	listHosts(list)
	writeJSON(w, 200, list)
}

func (s *Server) getProxyHost(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	h, err := s.Store.ProxyHostByID(r.Context(), id)
	if err != nil {
		fail(w, err)
		return
	}
	one := []store.ProxyHost{*h}
	s.withAuthUsers(r.Context(), one)
	withBotDefaults(one)
	writeJSON(w, 200, one[0])
}

func (s *Server) createProxyHost(w http.ResponseWriter, r *http.Request) {
	var in proxyHostInput
	if !decode(w, r, &in) {
		return
	}
	// A new host verifies the certificate of an HTTPS backend unless the request says
	// otherwise (hosts from before the setting keep "off", see migration 0037). With body
	// inspection in block mode it refuses bodies above the inspection limit unless the
	// request says otherwise (hosts from before the setting let them pass, migration 0038).
	h := &store.ProxyHost{BackendTLS: store.BackendTLS{Verify: true}, BodyOversize: store.BodyOversizeBlock}
	in.apply(h)
	var cert *store.Certificate
	var newCred *store.DNSCredential
	if err := advancedAllowed(r, "", in.AdvancedConfig); err != nil {
		fail(w, err)
		return
	}
	if err := locationsAdvancedAllowed(r, nil, h.Locations); err != nil {
		fail(w, err)
		return
	}
	v, err := s.Deployer.Apply(r.Context(), userID(r), "create proxy host "+strings.Join(in.Domains, ","), func(tx *store.Store) error {
		if in.CertificateRequest != nil {
			var err error
			if cert, newCred, err = s.orderCertificate(r, tx, h.Domains, in.CertificateRequest); err != nil {
				return err
			}
			h.CertificateID = &cert.ID
		}
		if in.BasicAuth != nil {
			h.AccessListID = nil
		}
		if err := applyLogin(h, in.Login); err != nil {
			return err
		}
		if err := checkProxyHost(r, tx, h); err != nil {
			return err
		}
		if err := tx.SaveProxyHost(r.Context(), h); err != nil {
			return err
		}
		if in.BasicAuth != nil {
			if err := applyBasicAuth(r.Context(), tx, h, nil, in.BasicAuth); err != nil {
				return err
			}
		}
		return checkHostLogin(r.Context(), tx, h)
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.startOrder(r, cert, newCred)
	s.audit(r, "proxy_host.create", fmt.Sprintf("proxy_host:%d", h.ID), auditHost(h))
	s.underAttackChanged()
	s.signinChanged()
	writeJSON(w, 201, map[string]any{"proxy_host": h, "version": v, "certificate": cert})
}

func (s *Server) updateProxyHost(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in proxyHostInput
	if !decode(w, r, &in) {
		return
	}
	var before, h *store.ProxyHost
	var cert *store.Certificate
	var newCred *store.DNSCredential
	v, err := s.Deployer.Apply(r.Context(), userID(r), fmt.Sprintf("update proxy host #%d", id), func(tx *store.Store) error {
		var err error
		if before, err = tx.ProxyHostByID(r.Context(), id); err != nil {
			return err
		}
		cp := *before
		h = &cp
		in.apply(h)
		if err := advancedAllowed(r, before.AdvancedConfig, h.AdvancedConfig); err != nil {
			return err
		}
		if err := locationsAdvancedAllowed(r, before.Locations, h.Locations); err != nil {
			return err
		}
		if in.CertificateRequest != nil {
			if cert, newCred, err = s.orderCertificate(r, tx, h.Domains, in.CertificateRequest); err != nil {
				return err
			}
			h.CertificateID = &cert.ID
		}
		if in.BasicAuth != nil {
			h.AccessListID = before.AccessListID // replaced by applyBasicAuth below
		}
		if err := applyLogin(h, in.Login); err != nil {
			return err
		}
		if err := checkProxyHost(r, tx, h); err != nil {
			return err
		}
		if err := tx.SaveProxyHost(r.Context(), h); err != nil {
			return err
		}
		if in.BasicAuth != nil {
			if err := applyBasicAuth(r.Context(), tx, h, before, in.BasicAuth); err != nil {
				return err
			}
		}
		return checkHostLogin(r.Context(), tx, h)
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.startOrder(r, cert, newCred)
	s.audit(r, "proxy_host.update", fmt.Sprintf("proxy_host:%d", id), map[string]any{"before": auditHost(before), "after": auditHost(h)})
	s.underAttackChanged()
	s.signinChanged()
	writeJSON(w, 200, map[string]any{"proxy_host": h, "version": v, "certificate": cert})
}

func (s *Server) deleteProxyHost(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var before *store.ProxyHost
	v, err := s.Deployer.Apply(r.Context(), userID(r), fmt.Sprintf("delete proxy host #%d", id), func(tx *store.Store) error {
		var err error
		if before, err = tx.ProxyHostByID(r.Context(), id); err != nil {
			return err
		}
		if err := tx.DeleteProxyHost(r.Context(), id); err != nil {
			return err
		}
		if before.AccessListID != nil { // remove the host's own password list
			if l, err := tx.AccessListByID(r.Context(), *before.AccessListID); err == nil && l.Name == ownListName(id) {
				_ = tx.DeleteAccessList(r.Context(), l.ID)
			}
		}
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "proxy_host.delete", fmt.Sprintf("proxy_host:%d", id), auditHost(before))
	s.underAttackChanged()
	s.signinChanged()
	writeJSON(w, 200, map[string]any{"version": v})
}

// ------------------------------------------------------------------ access queues

type waitroomInput struct {
	Name      string `json:"name"`
	Enabled   *bool  `json:"enabled"`
	Capacity  int    `json:"capacity"`
	ActiveTTL int    `json:"active_ttl"`
	GrantTTL  int    `json:"grant_ttl"`
	QueueTTL  int    `json:"queue_ttl"`
	Refresh   int    `json:"refresh"`
	AdmitRate int    `json:"admit_rate"`
	FailMode  string `json:"fail_mode"`
	MaxQueue  *int   `json:"max_queue"`
	MaxNewIP  *int   `json:"max_new_per_ip"`
	BindIP    bool   `json:"bind_ip"`
}

func (in waitroomInput) apply(wr *store.Waitroom) {
	def := func(v, d int) int {
		if v == 0 {
			return d
		}
		return v
	}
	wr.Name = in.Name
	wr.Enabled = in.Enabled == nil || *in.Enabled
	wr.Capacity = in.Capacity
	wr.ActiveTTL = def(in.ActiveTTL, 120)
	wr.GrantTTL = def(in.GrantTTL, 30)
	wr.QueueTTL = def(in.QueueTTL, 300)
	wr.Refresh = def(in.Refresh, 15)
	wr.AdmitRate = in.AdmitRate
	wr.FailMode = in.FailMode
	if wr.FailMode == "" {
		wr.FailMode = "open"
	}
	wr.MaxQueue, wr.MaxNewIP, wr.BindIP = 100000, 60, in.BindIP
	if in.MaxQueue != nil {
		wr.MaxQueue = *in.MaxQueue
	}
	if in.MaxNewIP != nil {
		wr.MaxNewIP = *in.MaxNewIP
	}
}

type waitroomView struct {
	store.Waitroom
	Live live.Stats `json:"live"`
}

func (s *Server) listWaitrooms(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListWaitrooms(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	out := make([]waitroomView, 0, len(list))
	for _, wr := range list {
		out = append(out, waitroomView{Waitroom: wr, Live: s.Live.Room(r.Context(), wr)})
	}
	writeJSON(w, 200, out)
}

func (s *Server) waitroomLive(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	wr, err := s.Store.WaitroomByID(r.Context(), id)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, 200, s.Live.Room(r.Context(), *wr))
}

func (s *Server) createWaitroom(w http.ResponseWriter, r *http.Request) {
	var in waitroomInput
	if !decode(w, r, &in) {
		return
	}
	wr := &store.Waitroom{}
	in.apply(wr)
	v, err := s.Deployer.Apply(r.Context(), userID(r), "create access queue "+in.Name, func(tx *store.Store) error {
		if err := validate.Waitroom(wr); err != nil {
			return err
		}
		list, err := tx.ListWaitrooms(r.Context())
		if err != nil {
			return err
		}
		for _, o := range list {
			if o.Name == wr.Name {
				return validate.Errors{{Field: "name", Code: "duplicate", Message: "an access queue with this name already exists"}}
			}
		}
		return tx.SaveWaitroom(r.Context(), wr)
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "waitroom.create", "waitroom:"+wr.Name, wr)
	writeJSON(w, 201, map[string]any{"waitroom": wr, "version": v})
}

func (s *Server) updateWaitroom(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in waitroomInput
	if !decode(w, r, &in) {
		return
	}
	var before, wr *store.Waitroom
	v, err := s.Deployer.Apply(r.Context(), userID(r), fmt.Sprintf("update access queue #%d", id), func(tx *store.Store) error {
		var err error
		if before, err = tx.WaitroomByID(r.Context(), id); err != nil {
			return err
		}
		cp := *before
		wr = &cp
		in.apply(wr)
		// The name keys Redis state and visitor cookies; renaming would orphan the live queue.
		if wr.Name != before.Name {
			return validate.Errors{{Field: "name", Code: "immutable", Message: "an access queue cannot be renamed"}}
		}
		if err := validate.Waitroom(wr); err != nil {
			return err
		}
		return tx.SaveWaitroom(r.Context(), wr)
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "waitroom.update", "waitroom:"+wr.Name, map[string]any{"before": before, "after": wr})
	writeJSON(w, 200, map[string]any{"waitroom": wr, "version": v})
}

func (s *Server) deleteWaitroom(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var before *store.Waitroom
	v, err := s.Deployer.Apply(r.Context(), userID(r), fmt.Sprintf("delete access queue #%d", id), func(tx *store.Store) error {
		var err error
		if before, err = tx.WaitroomByID(r.Context(), id); err != nil {
			return err
		}
		if err := tx.DeleteWaitroom(r.Context(), id); err != nil && !errors.Is(err, store.ErrNotFound) {
			return conflictError{err.Error()}
		}
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	// the gateway no longer serves the queue: drop its Redis state (best effort)
	if err := s.Live.Forget(r.Context(), before.Name); err != nil {
		slog.Warn("access queue state not removed", "queue", before.Name, "err", err)
	}
	s.audit(r, "waitroom.delete", "waitroom:"+before.Name, before)
	writeJSON(w, 200, map[string]any{"version": v})
}

// ------------------------------------------------------------------ certificates

func (s *Server) listCertificates(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListCertificates(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, 200, list)
}

// certError reports an error of certs.Parse on the form field it is about.
func certError(err error) validate.Errors {
	field := "certificate"
	var fe *certs.FieldError
	if errors.As(err, &fe) {
		field = fe.Field
	}
	return validate.Errors{{Field: field, Code: "invalid", Message: err.Error()}}
}

func (s *Server) uploadCertificate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        string `json:"name"`
		Certificate string `json:"certificate"`
		PrivateKey  string `json:"private_key"`
	}
	if !decode(w, r, &in) {
		return
	}
	info, err := certs.Parse([]byte(in.Certificate), []byte(in.PrivateKey))
	if err != nil {
		fail(w, certError(err))
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" && len(info.Domains) > 0 {
		name = info.Domains[0]
	}
	c := &store.Certificate{Name: name, Kind: "custom", Domains: info.Domains, NotAfter: info.NotAfter}
	err = s.Store.WithTx(r.Context(), func(tx *store.Store) error {
		if err := tx.CreateCertificate(r.Context(), c); err != nil {
			return err
		}
		return certs.Write(s.Paths.CertDir(c.ID), []byte(in.Certificate), []byte(in.PrivateKey))
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "certificate.upload", fmt.Sprintf("certificate:%d", c.ID), map[string]any{"name": c.Name, "domains": c.Domains, "not_after": c.NotAfter})
	writeJSON(w, 201, c)
}

// replaceCertificate swaps the certificate and key of an uploaded certificate in place
// (validated like an upload). It keeps its ID, so every host using it is redeployed
// with the new pair; if the deployment fails the previous files are put back.
func (s *Server) replaceCertificate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct {
		Name        string `json:"name"`
		Certificate string `json:"certificate"`
		PrivateKey  string `json:"private_key"`
	}
	if !decode(w, r, &in) {
		return
	}
	before, err := s.Store.CertificateByID(r.Context(), id)
	if err != nil {
		fail(w, err)
		return
	}
	if before.Kind != "custom" {
		fail(w, validate.Errors{{Field: "certificate", Code: "not_custom", Message: "only uploaded certificates can be replaced; ACME certificates are renewed by Corvus"}})
		return
	}
	info, err := certs.Parse([]byte(in.Certificate), []byte(in.PrivateKey))
	if err != nil {
		fail(w, certError(err))
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = before.Name
	}
	dir := filepath.FromSlash(s.Paths.CertDir(id))
	oldCert, errC := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	oldKey, errK := os.ReadFile(filepath.Join(dir, "privkey.pem"))
	v, err := s.Deployer.Apply(r.Context(), userID(r), fmt.Sprintf("replace certificate #%d", id), func(tx *store.Store) error {
		if err := tx.ReplaceCustomCertificate(r.Context(), id, name, info.Domains, info.NotAfter); err != nil {
			return err
		}
		return certs.Write(dir, []byte(in.Certificate), []byte(in.PrivateKey))
	})
	if err != nil {
		if errC == nil && errK == nil {
			_ = certs.Write(dir, oldCert, oldKey)
		}
		fail(w, err)
		return
	}
	after := *before
	after.Name, after.Domains, after.NotAfter, after.Status, after.LastError = name, info.Domains, info.NotAfter, "valid", ""
	after.LastErrorHint = ""
	s.audit(r, "certificate.replace", fmt.Sprintf("certificate:%d", id), map[string]any{
		"name": name, "domains_before": before.Domains, "domains": info.Domains, "not_after_before": before.NotAfter, "not_after": info.NotAfter})
	writeJSON(w, 200, map[string]any{"certificate": after, "version": v})
}

func (s *Server) deleteCertificate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	c, err := s.Store.CertificateByID(r.Context(), id)
	if err != nil {
		fail(w, err)
		return
	}
	if err := s.Store.DeleteCertificate(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(w, err)
		} else {
			fail(w, conflictError{err.Error()})
		}
		return
	}
	// The files stay on disk while older config versions (rollback targets) may still
	// reference them; the deployer removes them once none does (Deployer.pruneCerts).
	s.audit(r, "certificate.delete", fmt.Sprintf("certificate:%d", id), c)
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

// ------------------------------------------------------------------ deployments

func (s *Server) listDeployments(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if offset < 0 {
		offset = 0
	}
	list, err := s.Store.ListVersions(r.Context(), limit, offset)
	if err != nil {
		fail(w, err)
		return
	}
	total, _ := s.Store.CountVersions(r.Context())
	dirty, _ := s.Deployer.Dirty(r.Context())
	writeJSON(w, 200, map[string]any{"versions": list, "dirty": dirty, "total": total, "limit": limit, "offset": offset})
}

func (s *Server) redeploy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Message string `json:"message"`
	}
	if r.ContentLength > 0 && !decode(w, r, &in) {
		return
	}
	msg := strings.TrimSpace(in.Message)
	if msg == "" {
		msg = "manual deployment"
	}
	v, err := s.Deployer.Apply(r.Context(), userID(r), msg, nil)
	if err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "deploy.apply", fmt.Sprintf("version:%d", v.ID), map[string]string{"message": msg})
	writeJSON(w, 201, v)
}

func (s *Server) rollback(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	v, err := s.Deployer.Rollback(r.Context(), userID(r), id)
	if err != nil {
		var terr *deploy.TestError
		if errors.As(err, &terr) || errors.Is(err, store.ErrNotFound) {
			fail(w, err)
		} else {
			fail(w, conflictError{err.Error()})
		}
		return
	}
	s.audit(r, "deploy.rollback", fmt.Sprintf("version:%d", id), map[string]any{"new_version": v.ID})
	writeJSON(w, 201, v)
}

// deploymentFiles returns the generated configuration of a version (read-only view).
func (s *Server) deploymentFiles(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	v, err := s.Store.VersionByID(r.Context(), id)
	if err != nil {
		fail(w, err)
		return
	}
	if v.Dir == "" {
		writeJSON(w, 200, map[string]any{"files": map[string]string{}})
		return
	}
	root, err := s.Deployer.VersionPath(v.Dir)
	if err != nil {
		writeErr(w, http.StatusConflict, "invalid_version_dir", "the files of this version cannot be shown")
		return
	}
	files := map[string]string{}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err == nil && len(b) < 256<<10 {
			rel, _ := filepath.Rel(root, p)
			if strings.HasSuffix(rel, ".htpasswd") {
				b = []byte("# password hashes are not displayed\n") // F12
			}
			files[filepath.ToSlash(rel)] = string(b)
		}
		return nil
	})
	s.audit(r, "deploy.files_viewed", fmt.Sprintf("version:%d", id), nil)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	writeJSON(w, 200, map[string]any{"version": v, "names": names, "files": files})
}

// ------------------------------------------------------------------ audit

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	list, err := s.Store.ListAudit(r.Context(), limit)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, 200, list)
}
