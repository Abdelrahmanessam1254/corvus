// Package validate checks user input before it is stored or rendered into
// nginx configuration. Everything rendered into config must pass through here:
// values are whitelisted so they cannot inject directives.
package validate

import (
	"errors"
	"fmt"
	"net"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"corvus/control/internal/store"
)

// FieldError describes a single invalid field (field name + message key for i18n).
type FieldError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Errors []FieldError

// braceVarRe matches an nginx ${name} variable reference.
var braceVarRe = regexp.MustCompile(`^\$\{[A-Za-z0-9_]+\}`)

func (e Errors) Error() string {
	parts := make([]string, len(e))
	for i, f := range e {
		parts[i] = f.Field + ": " + f.Message
	}
	return "invalid input: " + strings.Join(parts, "; ")
}

func (e *Errors) add(field, code, format string, a ...any) {
	*e = append(*e, FieldError{Field: field, Code: code, Message: fmt.Sprintf(format, a...)})
}

func (e Errors) OrNil() error {
	if len(e) == 0 {
		return nil
	}
	return e
}

var (
	labelRe    = `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`
	domainRe   = regexp.MustCompile(`^(\*\.)?(` + labelRe + `\.)*` + labelRe + `$`)
	upstreamRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9_.-]{0,251}[a-z0-9])?$`)
	pathRe     = regexp.MustCompile(`^/[A-Za-z0-9._~/-]{0,199}$`)
	roomRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

// Domain reports whether d is a valid (optionally wildcard) DNS name.
func Domain(d string) bool {
	return len(d) <= 253 && domainRe.MatchString(d)
}

// ProxyHost normalizes and validates a proxy host in place.
// Upper bounds of a proxy host's upload size (MB, 1 TB) and upstream timeout (s, 1 day).
const (
	MaxUploadMB         = 1048576
	MaxUpstreamTimeoutS = 86400
)

func ProxyHost(h *store.ProxyHost) error {
	var errs Errors
	notes(&errs, "notes", &h.Notes)
	switch h.BodyInspection {
	case "":
		h.BodyInspection = "log" // baseline: detect (log only) unless explicitly turned off
	case "off", "log", "block":
	default:
		errs.add("body_inspection", "invalid", "body inspection must be off, log or block")
	}
	switch h.SecurityHeaders {
	case "":
		h.SecurityHeaders = "off" // never changes responses unless explicitly chosen
	case "off", "basic", "strict":
	default:
		errs.add("security_headers", "invalid", "security headers must be off, basic or strict")
	}
	underAttack(&errs, h)
	hostLogin(&errs, &h.Login)
	bodyOversize(&errs, h)
	exploitExempt(&errs, h)
	if h.BodyMaxKB == 0 {
		h.BodyMaxKB = 1024
	}
	if h.BodyMaxKB < 16 || h.BodyMaxKB > 8192 {
		errs.add("body_max_kb", "invalid", "body inspection limit must be 16-8192 KiB")
	}
	if h.MaxUploadMB != nil && (*h.MaxUploadMB < 0 || *h.MaxUploadMB > MaxUploadMB) {
		errs.add("max_upload_mb", "invalid", "maximum upload size must be 0 (unlimited) to %d MB", MaxUploadMB)
	}
	if h.UpstreamTimeoutS != nil && (*h.UpstreamTimeoutS < 1 || *h.UpstreamTimeoutS > MaxUpstreamTimeoutS) {
		errs.add("upstream_timeout_s", "invalid", "upstream timeout must be 1-%d seconds", MaxUpstreamTimeoutS)
	}
	h.Domains = hostDomains(&errs, h.Domains)
	underAttackCookieDomain(&errs, h)

	h.ForwardScheme = strings.ToLower(strings.TrimSpace(h.ForwardScheme))
	if h.ForwardScheme == "" {
		h.ForwardScheme = "http"
	}
	if h.ForwardScheme != "http" && h.ForwardScheme != "https" {
		errs.add("forward_scheme", "invalid", "scheme must be http or https")
	}
	if h.Content == store.ContentPage && strings.TrimSpace(h.ForwardHost) == "" {
		// a host that serves a page needs no forward target
		h.ForwardHost, h.ForwardPort, h.ExtraTargets = "", 0, []store.Target{}
	} else {
		h.ForwardHost = forwardHost(&errs, "forward_host", h.ForwardHost, true)
		if h.ForwardPort < 1 || h.ForwardPort > 65535 {
			errs.add("forward_port", "invalid", "port must be 1-65535")
		}
		extraTargets(&errs, h)
	}

	if h.WaitroomPath == "" {
		h.WaitroomPath = "/"
	}
	if !pathRe.MatchString(h.WaitroomPath) || strings.Contains(h.WaitroomPath, "//") || strings.Contains(h.WaitroomPath, "/../") || strings.HasSuffix(h.WaitroomPath, "/..") {
		errs.add("waitroom_path", "invalid", "path must start with / and contain only letters, digits and ._~/-")
	}
	if strings.HasPrefix(h.WaitroomPath, "/__corvus") {
		errs.add("waitroom_path", "reserved", "/__corvus is reserved")
	}
	rateLimitPaths(&errs, h)
	if h.SSLForced && h.CertificateID == nil {
		errs.add("ssl_forced", "needs_certificate", "HTTPS redirect requires a certificate")
	}
	if h.HTTP3 && h.CertificateID == nil {
		errs.add("http3", "needs_certificate", "HTTP/3 requires a certificate")
	}
	if h.ClientIP == "" {
		h.ClientIP = "direct"
	}
	if !ClientIPMode(h.ClientIP) {
		errs.add("client_ip", "invalid", "client_ip must be direct, cloudflare or trusted_proxies")
	}
	if err := AdvancedConfig(h.AdvancedConfig); err != nil {
		errs.add("advanced_config", "invalid", "%s", err.Error())
	}
	locations(&errs, h)
	content(&errs, h)
	backendTLS(&errs, h)
	return errs.OrNil()
}

// schemePortPathHint says what is wrong with a host or domain typed with a scheme, a port
// or a path, or "" when it has none of them. schemeField and portField say whether the form
// has its own scheme or port field to point to.
func schemePortPathHint(s, what string, schemeField, portField bool) string {
	switch {
	case strings.Contains(s, "://"):
		if schemeField {
			return "enter only the " + what + ", without http:// or https:// (choose the scheme separately)"
		}
		return "enter only the " + what + ", without http:// or https://"
	case strings.Contains(s, "/"):
		return "enter only the " + what + ", without a path"
	case strings.Contains(s, ":"):
		if portField {
			return "enter only the " + what + ", without a port (set the port separately)"
		}
		return "enter only the " + what + ", without a port"
	}
	return ""
}

// DomainHint says why a domain name is invalid (scheme, port, or path),
// or "" when none of those is the problem.
func DomainHint(d string) string {
	return schemePortPathHint(d, "domain name", false, false)
}

// forwardHost normalizes and checks an upstream host name or IPv4 address. schemeField
// says whether the form has a scheme field next to it (proxy hosts do, streams do not).
func forwardHost(errs *Errors, field, host string, schemeField bool) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			errs.add(field, "ipv6_unsupported", "IPv6 upstreams are not supported yet")
		}
	} else if !upstreamRe.MatchString(host) {
		if hint := schemePortPathHint(host, "host name or IPv4 address", schemeField, true); hint != "" {
			errs.add(field, "invalid", "invalid upstream host %q: %s", host, hint)
		} else {
			errs.add(field, "invalid", "invalid upstream host %q", host)
		}
	}
	return host
}

// hostDomains normalizes a host's server names (lower case, trimmed, deduplicated).
func hostDomains(errs *Errors, in []string) []string {
	seen := map[string]bool{}
	var domains []string
	for _, d := range in {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		if !Domain(d) {
			if hint := schemePortPathHint(d, "domain name", false, false); hint != "" {
				errs.add("domains", "invalid_domain", "invalid domain name %q: %s", d, hint)
			} else {
				errs.add("domains", "invalid_domain", "invalid domain name %q", d)
			}
		}
		domains = append(domains, d)
	}
	if len(domains) == 0 {
		errs.add("domains", "required", "at least one domain is required")
	}
	if len(domains) > 50 {
		errs.add("domains", "too_many", "at most 50 domains per host")
	}
	return domains
}

// RedirectCodes are the HTTP status codes a redirection host may answer with.
var RedirectCodes = []int{301, 302, 303, 307, 308}

// redirectTargetRe: host (DNS name or IPv4), optional port, optional path/query. The
// target is rendered unquoted into `return`, so whitespace, quotes, ';', '{', '}', '$',
// '\' and '#' are never allowed.
var redirectTargetRe = regexp.MustCompile(`^(` + labelRe + `\.)*` + labelRe + `(:[0-9]{1,5})?(/[A-Za-z0-9._~/%+=&?,:@!*()-]*)?$`)

// redirectTarget lower-cases the host of a redirect target (host[:port][/path]) and
// checks it: problem is "" (fine), "invalid" (longer than maxLen or not matching
// redirectTargetRe) or "port" (port out of range).
func redirectTarget(s string, maxLen int) (target, problem string) {
	host, rest := s, ""
	if i := strings.IndexAny(s, ":/"); i >= 0 {
		host, rest = s[:i], s[i:]
	}
	target = strings.ToLower(host) + rest
	if len(target) > maxLen || !redirectTargetRe.MatchString(target) {
		return target, "invalid"
	}
	if strings.HasPrefix(rest, ":") {
		port, _, _ := strings.Cut(rest[1:], "/")
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return target, "port"
		}
	}
	return target, ""
}

// RedirectionHost normalizes and validates a redirection host in place.
func RedirectionHost(h *store.RedirectionHost) error {
	var errs Errors
	notes(&errs, "notes", &h.Notes)
	h.Domains = hostDomains(&errs, h.Domains)
	h.ForwardScheme = strings.ToLower(strings.TrimSpace(h.ForwardScheme))
	if h.ForwardScheme == "" || h.ForwardScheme == "$scheme" {
		h.ForwardScheme = "auto"
	}
	if h.ForwardScheme != "auto" && h.ForwardScheme != "http" && h.ForwardScheme != "https" {
		errs.add("forward_scheme", "invalid", "scheme must be auto, http or https")
	}
	var problem string
	h.ForwardDomain, problem = redirectTarget(strings.TrimSpace(h.ForwardDomain), 500)
	switch {
	case h.ForwardDomain == "":
		errs.add("forward_domain", "required", "a target domain is required")
	case strings.Contains(h.ForwardDomain, "://"):
		errs.add("forward_domain", "invalid", "enter the domain without http:// or https:// (choose the scheme separately)")
	case problem == "invalid":
		errs.add("forward_domain", "invalid", "invalid target %q (domain, optional :port and /path)", h.ForwardDomain)
	case problem == "port":
		errs.add("forward_domain", "invalid", "port must be 1-65535")
	}
	if h.HTTPCode == 0 {
		h.HTTPCode = 301
	}
	if !slices.Contains(RedirectCodes, h.HTTPCode) {
		errs.add("http_code", "invalid", "status code must be 301, 302, 303, 307 or 308")
	}
	if h.SSLForced && h.CertificateID == nil {
		errs.add("ssl_forced", "needs_certificate", "HTTPS redirect requires a certificate")
	}
	if err := AdvancedConfig(h.AdvancedConfig); err != nil {
		errs.add("advanced_config", "invalid", "%s", err.Error())
	}
	return errs.OrNil()
}

// deniedDirectives may not appear in operator snippets: they would run code in
// the gateway (Lua/JS/Perl), read secrets from the environment, pull in arbitrary
// files (F10), or make the gateway write files it chooses the name of (a response
// stored as hosts/x.conf is configuration at the next reload).
var deniedDirective = regexp.MustCompile(`^(?:.*_by_lua(?:_block|_file)?|lua_\S+|access_by_lua\S*|js_\S+|perl\S*|include|load_module|env|ssl_engine|daemon|master_process|user|pid|working_directory|worker_\S+|thread_pool|lock_file` +
	`|(?:proxy|fastcgi|uwsgi|scgi)_store(?:_access)?|\S+_temp_path|client_body_in_file_only|dav_\S+|create_full_put_path)$`)

// sensitivePath: root/alias may not expose the data volume or system directories.
var sensitivePath = regexp.MustCompile(`^/(?:$|data|etc|proc|sys|root|run|usr|opt|tmp|dev|bin|sbin|lib|lib64|home|var/(?:lib|run|log|cache|spool|tmp))(?:/|$)`)

// dataDir is where Corvus keeps its state (CORVUS_DATA_DIR); see SetDataDir.
var dataDir = "/data"

// SetDataDir tells the checks where the data volume is when it is not /data, so that
// root/alias cannot expose it there either. Call it once at startup.
func SetDataDir(dir string) {
	if dir = path.Clean(filepath.ToSlash(dir)); strings.HasPrefix(dir, "/") {
		dataDir = dir
	}
}

// within reports whether p is dir or below it (both cleaned, absolute).
func within(p, dir string) bool {
	return p == dir || dir == "/" || strings.HasPrefix(p, dir+"/")
}

// webRootError checks the directory of a root/alias directive: it must be a literal
// absolute path (no variables, which are resolved per request) and, once cleaned the
// way the file system reads it ("//data", "/./data", "/x/../data" are all /data), stay
// out of the data volume and system directories, and not be a directory above the
// data volume either.
func webRootError(name, v string) error {
	v = strings.Trim(v, `"'`)
	if strings.ContainsAny(v, "$\\") {
		return fmt.Errorf("%s must be a plain directory path without variables", name)
	}
	if !strings.HasPrefix(v, "/") {
		return fmt.Errorf("%s must be an absolute path", name)
	}
	clean := path.Clean(v)
	// "/var" itself is above /var/lib, /var/log, ...; below it only those are refused
	if sensitivePath.MatchString(clean) || clean == "/var" || within(clean, dataDir) || within(dataDir, clean) {
		return fmt.Errorf("%s may not point to %s", name, v)
	}
	return nil
}

// logTargetError checks where an access_log/error_log directive writes: nowhere, to
// the container's output, to syslog, or to a literal *.log file. The gateway can write
// to the whole data volume, so any other name could be the database or a file that is
// read as configuration.
func logTargetError(name, v string) error {
	switch {
	case v == "off", v == "stderr", v == "/dev/null", v == "/dev/stdout", v == "/dev/stderr", strings.HasPrefix(v, "syslog:"):
		return nil
	case strings.ContainsAny(v, "$\\") || !strings.HasPrefix(v, "/") || !strings.HasSuffix(path.Clean(v), ".log"):
		return fmt.Errorf("%s may only write to off, stderr, syslog: or an absolute *.log file path without variables", name)
	}
	return nil
}

// AdvancedConfig checks raw nginx snippets inserted into a server block. It
// tokenizes the way nginx does (quotes with escapes, "#" comments only at a
// token start, ${var} inside tokens) so braces cannot be hidden from the check,
// rejects dangerous directives, and keeps the snippet inside its server block.
// Final validation is `openresty -t`.
func AdvancedConfig(s string) error {
	if len(s) > 20000 {
		return fmt.Errorf("advanced config is limited to 20000 characters")
	}
	if strings.ContainsRune(s, 0) {
		return fmt.Errorf("invalid character")
	}
	return AdvancedStatements(s, func(stmt []string, _ int, _ bool) error {
		name := strings.ToLower(stmt[0])
		if deniedDirective.MatchString(name) {
			return fmt.Errorf("directive %q is not allowed in advanced configuration", stmt[0])
		}
		if (name == "root" || name == "alias") && len(stmt) > 1 {
			if err := webRootError(name, stmt[1]); err != nil {
				return err
			}
		}
		if (name == "access_log" || name == "error_log") && len(stmt) > 1 {
			if err := logTargetError(name, stmt[1]); err != nil {
				return err
			}
		}
		return nil
	})
}

// AdvancedStatements is the one reader of advanced config snippets: the checks
// above and every "does the snippet already set X" question go through it, so
// they cannot disagree about what is a quote or a comment. It calls fn for each
// statement with its unquoted tokens (never empty), the block depth it stands at
// (0 = the snippet's own level) and whether it opens a block ("{") rather than
// ending in ";". tokens is reused between calls. An error from fn stops the walk
// and is returned; a syntax error (unterminated quote, bad ${...}, missing ";",
// unbalanced braces) is returned after the statements before it were reported.
func AdvancedStatements(s string, fn func(tokens []string, depth int, block bool) error) error {
	depth := 0
	var stmt []string // tokens of the current statement
	var tok strings.Builder
	inTok := false
	flush := func() {
		if inTok {
			stmt = append(stmt, tok.String())
			tok.Reset()
			inTok = false
		}
	}
	end := func(block bool) error {
		if len(stmt) == 0 {
			return nil
		}
		err := fn(stmt, depth, block)
		stmt = stmt[:0]
		return err
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\'':
			if inTok && tok.Len() > 0 { // quote inside a token is literal for nginx; treat as part of it
				tok.WriteByte(c)
				continue
			}
			flush()
			q := c
			var v strings.Builder
			j := i + 1
			for ; j < len(s); j++ {
				if s[j] == '\\' && j+1 < len(s) {
					v.WriteByte(s[j+1])
					j++
					continue
				}
				if s[j] == q {
					break
				}
				v.WriteByte(s[j])
			}
			if j >= len(s) {
				return fmt.Errorf("unterminated quote")
			}
			stmt = append(stmt, v.String())
			i = j
		case c == '#' && !inTok:
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '$' && i+1 < len(s) && s[i+1] == '{':
			// ${name}: only a variable name may stand between the braces, as for nginx
			m := braceVarRe.FindString(s[i:])
			if m == "" {
				return fmt.Errorf("invalid ${...} variable: only ${name} is allowed")
			}
			tok.WriteString(m)
			inTok = true
			i += len(m) - 1
		case c == '\\' && i+1 < len(s):
			tok.WriteByte(s[i+1])
			inTok = true
			i++
		case c == ';':
			flush()
			if err := end(false); err != nil {
				return err
			}
		case c == '{':
			flush()
			if err := end(true); err != nil {
				return err
			}
			depth++
		case c == '}':
			flush()
			if len(stmt) > 0 {
				return fmt.Errorf("missing ';' before '}'")
			}
			depth--
			if depth < 0 {
				return fmt.Errorf("unbalanced '}' (would close the server block)")
			}
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			flush()
		default:
			tok.WriteByte(c)
			inTok = true
		}
	}
	flush()
	if len(stmt) > 0 {
		return fmt.Errorf("missing ';' at the end")
	}
	if depth != 0 {
		return fmt.Errorf("unbalanced '{'")
	}
	return nil
}

// errFound stops an AdvancedStatements walk once the answer is known.
var errFound = errors.New("found")

// HasRootLocation reports whether the advanced config defines `location /`,
// in which case the generated default location is omitted (NPM-compatible).
// Only a top-level block whose single argument is "/" counts, quoted or not.
// A modifier (`location = /`, `location ^~ /`) is deliberately not a root
// location: `= /` serves the exact path only, so the default location is still
// needed beside it, and the others have never been treated as one.
func HasRootLocation(s string) bool {
	return AdvancedStatements(s, func(t []string, depth int, block bool) error {
		if depth == 0 && block && len(t) == 2 && t[0] == "location" && t[1] == "/" {
			return errFound
		}
		return nil
	}) == errFound
}

// hasLocation reports whether the snippet has a location block at any depth.
func hasLocation(s string) bool {
	return AdvancedStatements(s, func(t []string, _ int, _ bool) error {
		if t[0] == "location" {
			return errFound
		}
		return nil
	}) == errFound
}

// Waitroom normalizes and validates an access queue in place.
func Waitroom(w *store.Waitroom) error {
	var errs Errors
	w.Name = strings.ToLower(strings.TrimSpace(w.Name))
	if !roomRe.MatchString(w.Name) {
		errs.add("name", "invalid", "name must be 1-32 chars of a-z, 0-9 and '-' (starting with a letter or digit)")
	}
	rng := func(field string, v, lo, hi int) {
		if v < lo || v > hi {
			errs.add(field, "range", "must be between %d and %d", lo, hi)
		}
	}
	rng("capacity", w.Capacity, 1, 10_000_000)
	rng("active_ttl", w.ActiveTTL, 10, 86400)
	rng("grant_ttl", w.GrantTTL, 5, 3600)
	rng("queue_ttl", w.QueueTTL, 10, 86400)
	rng("refresh", w.Refresh, 1, 3600)
	if w.Refresh*2 > w.ActiveTTL {
		errs.add("refresh", "too_long", "refresh must be at most half of active_ttl")
	}
	rng("admit_rate", w.AdmitRate, 0, 100_000)
	rng("max_queue", w.MaxQueue, 0, 5_000_000)
	rng("max_new_per_ip", w.MaxNewIP, 0, 100_000)
	if w.FailMode != "open" && w.FailMode != "closed" {
		errs.add("fail_mode", "invalid", "fail_mode must be open or closed")
	}
	return errs.OrNil()
}

// ClientIPMode values accepted for proxy hosts.
func ClientIPMode(m string) bool { return m == "direct" || m == "cloudflare" || m == "trusted_proxies" }

// RealIPHeaders that may carry the client address from a trusted proxy.
var RealIPHeaders = []string{"X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP"}

func RealIPHeader(h string) bool {
	return slices.Contains(RealIPHeaders, h)
}

// MaxRequestsPerMinute bounds a per-minute rate (100000 requests per second otherwise).
const MaxRequestsPerMinute = 6000000

// MaxRateLimitPaths is the most path policies a proxy host may have.
const MaxRateLimitPaths = 20

// rateLimitPaths validates the path policies of a proxy host in place: path prefixes like
// the access queue path (not "/": that is the host's own policy), each at most once.
func rateLimitPaths(errs *Errors, h *store.ProxyHost) {
	if h.RateLimitPaths == nil {
		h.RateLimitPaths = []store.RateLimitPath{}
	}
	if len(h.RateLimitPaths) > MaxRateLimitPaths {
		errs.add("rate_limit_paths", "too_many", "at most %d path rate limits", MaxRateLimitPaths)
		return
	}
	seen := map[string]bool{}
	for i := range h.RateLimitPaths {
		p := &h.RateLimitPaths[i]
		f := fmt.Sprintf("rate_limit_paths[%d]", i)
		p.Path = strings.TrimSpace(p.Path)
		if len(p.Path) > 1 {
			p.Path = strings.TrimRight(p.Path, "/")
		}
		switch {
		case p.Path == "/" || p.Path == "":
			errs.add(f+".path", "invalid", "enter a path below / (the host's own policy covers every path)")
		case !pathRe.MatchString(p.Path) || strings.Contains(p.Path, "//") || strings.Contains(p.Path+"/", "/../") || strings.Contains(p.Path+"/", "/./"):
			errs.add(f+".path", "invalid", "path must start with / and contain only letters, digits and ._~/-")
		case strings.HasPrefix(p.Path, "/__corvus"):
			errs.add(f+".path", "reserved", "/__corvus is reserved")
		case seen[strings.ToLower(p.Path)]:
			errs.add(f+".path", "duplicate", "%s is listed twice", p.Path)
		}
		seen[strings.ToLower(p.Path)] = true
		if p.RateLimitID < 1 {
			errs.add(f+".rate_limit_id", "required", "choose a rate limit policy")
		}
	}
}

// RateLimitsCompatible reports whether the policies applied together to the requests of
// one proxy host (its own and its path policies) can share one response status and
// observe mode: nginx sets both per location, for every limit in it.
func RateLimitsCompatible(list []*store.RateLimit) error {
	for _, r := range list[min(1, len(list)):] {
		if r.StatusCode != list[0].StatusCode || r.DryRun != list[0].DryRun {
			return fmt.Errorf("rate limit policies %q and %q answer with different status codes or observe modes; policies used on the same host must match", list[0].Name, r.Name)
		}
	}
	return nil
}

var policyNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$`)

// RateLimit validates a rate limit policy in place.
func RateLimit(r *store.RateLimit) error {
	var errs Errors
	r.Name = strings.TrimSpace(r.Name)
	if !policyNameRe.MatchString(r.Name) {
		errs.add("name", "invalid", "name must be 1-64 characters (letters, digits, space, _ . -)")
	}
	switch {
	case r.RequestsPerMinute < 0 || r.RequestsPerMinute > MaxRequestsPerMinute:
		errs.add("requests_per_minute", "range", "must be between 1 and %d", MaxRequestsPerMinute)
	case r.RequestsPerMinute > 0:
		r.RequestsPerSecond = 0 // the rate is per minute
	case r.RequestsPerSecond < 1 || r.RequestsPerSecond > 100000:
		errs.add("requests_per_second", "range", "must be between 1 and 100000")
	}
	if r.Burst < 0 || r.Burst > 100000 {
		errs.add("burst", "range", "must be between 0 and 100000")
	}
	if r.BurstMode == "" {
		r.BurstMode = store.BurstNoDelay
	}
	if r.BurstMode != store.BurstNoDelay && r.BurstMode != store.BurstDelay {
		errs.add("burst_mode", "invalid", "burst mode must be nodelay or delay")
	}
	if r.BurstMode == store.BurstNoDelay {
		r.BurstDelay = 0
	}
	if r.BurstMode == store.BurstDelay && r.Burst >= 0 && (r.BurstDelay < 0 || r.BurstDelay > r.Burst) {
		errs.add("burst_delay", "range", "must be between 0 and the burst")
	}
	if r.MaxConnections < 0 || r.MaxConnections > 100000 {
		errs.add("max_connections", "range", "must be between 0 and 100000")
	}
	if r.StatusCode == 0 {
		r.StatusCode = 429
	}
	if r.StatusCode != 429 && r.StatusCode != 503 && r.StatusCode != 403 {
		errs.add("status_code", "invalid", "status code must be 429, 503 or 403")
	}
	return errs.OrNil()
}

var usernameRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

// AccessList validates an access list in place (rules must already be normalized CIDRs or "all").
func AccessList(a *store.AccessList) error {
	var errs Errors
	a.Name = strings.TrimSpace(a.Name)
	if !policyNameRe.MatchString(a.Name) {
		errs.add("name", "invalid", "name must be 1-64 characters (letters, digits, space, _ . -)")
	}
	// Basic-auth only: IP rules moved to security rules (allow/deny are always empty).
	a.Satisfy, a.Allow, a.Deny = "all", []string{}, []string{}
	seen := map[string]bool{}
	for _, u := range a.Users {
		if !usernameRe.MatchString(u.Username) {
			errs.add("users", "invalid", "the user name %q must be 1-64 letters, digits or . _ @ -", u.Username)
		}
		if seen[u.Username] {
			errs.add("users", "duplicate", "duplicate username %q", u.Username)
		}
		seen[u.Username] = true
	}
	if len(a.Users) == 0 {
		errs.add("users", "empty", "add at least one user")
	}
	return errs.OrNil()
}
