// Package compiler renders the stored configuration into a self-contained
// OpenResty configuration directory (nginx.conf, hosts/*.conf, policy.json).
// Every version directory references only its own files, so it can be tested
// with `openresty -t` before it becomes live and kept for rollback.
package compiler

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/template"

	"corvus/control/internal/detections"
	"corvus/control/internal/ipset"
	"corvus/control/internal/netcfg"
	"corvus/control/internal/sigs"
	"corvus/control/internal/store"
	"corvus/control/internal/validate"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

var tmpl = template.Must(template.New("").Funcs(template.FuncMap{
	"join": strings.Join,
	// rxpath turns a validated path (letters, digits, ._~/-) into a regex prefix.
	"rxpath": func(p string) string {
		p = strings.TrimRight(p, "/")
		return strings.NewReplacer(".", `\.`).Replace(p)
	},
}).ParseFS(templateFS, "templates/*.tmpl"))

// Paths are absolute locations inside the gateway container.
type Paths struct {
	DataDir     string // e.g. /data
	LuaDir      string // e.g. /opt/corvus/lua
	HTMLDir     string // e.g. /opt/corvus/html
	MimeTypes   string // e.g. /usr/local/openresty/nginx/conf/mime.types
	Resolver    string // DNS resolver for upstream names, e.g. 127.0.0.11 (Docker)
	HTTPPort    int    // container port for HTTP (80)
	HTTPSPort   int    // container port for HTTPS (443)
	StatusPort  int    // loopback-only status port used to confirm reloads (9180)
	ACMEPort    int    // loopback port where corvus-control answers HTTP-01 challenges (9181)
	DefaultCert string // directory holding the default fullchain.pem/privkey.pem
	// IPv6 adds `listen [::]:port` to every public server (only when the system has
	// IPv6: nginx fails to start if it cannot bind an IPv6 socket).
	IPv6 bool
	// ResolverIPv6 lets the resolver return IPv6 (AAAA) answers for forward hosts.
	// Off by default: on a host without IPv6 routes a name with both A and AAAA
	// records would intermittently fail.
	ResolverIPv6 bool
	AdminPort    int // admin console/API port inside the container (9443); 0 = unknown
	RedisPort    int // loopback port of the bundled Valkey (6379); 0 = none
	HealthPort   int // port of the optional health listener (CORVUS_HEALTH_LISTEN); 0 = off
	// PPHTTPPort / PPHTTPSPort are the PROXY protocol listeners from the network
	// settings (see WithNetwork); 0 = off. Every public server also listens on them.
	PPHTTPPort  int
	PPHTTPSPort int
	// CABundle is the file with the public CAs a verified HTTPS backend must chain to
	// ("" = DefaultCABundle); a host's own CA bundle replaces it for that host.
	CABundle string
	// ConsoleCert is the admin console's own certificate when it is the self-signed
	// default ("" = unknown or the operator's own): a host that forwards to the console
	// over HTTPS verifies against exactly this certificate.
	ConsoleCert string
	// ScenarioDictMB is the size of lua_shared_dict corvus_scn, the behaviour scenario
	// counters (CORVUS_SCENARIO_DICT_MB, see ScenarioDictSize); 0 = DefaultScenarioDictMB.
	ScenarioDictMB int
	// HTTP3 lets proxy hosts that have HTTP/3 switched on be served over QUIC (CORVUS_HTTP3;
	// false = no UDP listener at all). HTTP3Port is the public UDP port announced in
	// Alt-Svc (CORVUS_HTTP3_PORT; 0 = HTTPSPort).
	HTTP3     bool
	HTTP3Port int
	// HTTP3ReloadDrain is how long, in seconds, a worker that a reload shuts down may go
	// on reading the QUIC socket for the HTTP/3 requests it is answering
	// (CORVUS_HTTP3_RELOAD_DRAIN, see HTTP3Drain); 0 = DefaultHTTP3ReloadDrain,
	// HTTP3ReloadDrainOff = workers never leave the socket.
	HTTP3ReloadDrain int
	// Compression lists the response compression algorithms offered, out of "gzip", "br"
	// and "zstd" (CORVUS_COMPRESSION); nil = the default (DefaultCompression: gzip).
	Compression []string
}

// Size of the behaviour scenario counters (lua_shared_dict corvus_scn, ADR-007): about
// 130,000 entries per 16 MB.
const (
	DefaultScenarioDictMB = 16
	MinScenarioDictMB     = 8
	MaxScenarioDictMB     = 256
)

// ScenarioDictSize reads CORVUS_SCENARIO_DICT_MB: empty is the default; a value that is
// not a whole number of megabytes in MinScenarioDictMB..MaxScenarioDictMB is an error,
// returned with the default so the gateway still starts.
func ScenarioDictSize(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultScenarioDictMB, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < MinScenarioDictMB || n > MaxScenarioDictMB {
		return DefaultScenarioDictMB, fmt.Errorf("CORVUS_SCENARIO_DICT_MB=%q: must be %d-%d (megabytes); using %d",
			raw, MinScenarioDictMB, MaxScenarioDictMB, DefaultScenarioDictMB)
	}
	return n, nil
}

// ScenarioDictMBOrDefault is the rendered size of corvus_scn.
func (p Paths) ScenarioDictMBOrDefault() int {
	if p.ScenarioDictMB < MinScenarioDictMB || p.ScenarioDictMB > MaxScenarioDictMB {
		return DefaultScenarioDictMB
	}
	return p.ScenarioDictMB
}

// DefaultCABundle is the public CA bundle of the image (Alpine ca-certificates).
const DefaultCABundle = "/etc/ssl/certs/ca-certificates.crt"

// backendVerifyDepth is the longest chain accepted from a backend: leaf, up to two
// intermediates, root.
const backendVerifyDepth = 3

// WithNetwork returns p with the PROXY protocol listeners of the network settings.
func (p Paths) WithNetwork(n store.NetworkSettings) Paths {
	p.PPHTTPPort, p.PPHTTPSPort = 0, 0
	if n.ProxyProtocol.Enabled {
		p.PPHTTPPort, p.PPHTTPSPort = n.ProxyProtocol.HTTPPort, n.ProxyProtocol.HTTPSPort
	}
	return p
}

// CheckProxyProtocol validates the PROXY protocol settings: two distinct valid ports
// that neither Corvus nor a stream uses (any stream: a disabled one may be enabled
// later), and trusted sources to accept the header from (pp.Trusted; without them the
// client address in the header would never be used). While disabled, only the port
// range and the trusted list's format are checked, and that the list isn't empty while
// a stream accepts the PROXY protocol.
func CheckProxyProtocol(p Paths, pp store.ProxyProtocol, streams []store.Stream) validate.Errors {
	p.PPHTTPPort, p.PPHTTPSPort = 0, 0
	reserved := p.ReservedPorts()
	var errs validate.Errors
	trusted, err := netcfg.NormalizeTrustedCIDRs(pp.Trusted)
	if err != nil {
		errs = append(errs, validate.FieldError{Field: "proxy_protocol.trusted", Code: "invalid", Message: err.Error()})
	}
	for _, f := range []struct {
		field string
		port  int
	}{{"proxy_protocol.http_port", pp.HTTPPort}, {"proxy_protocol.https_port", pp.HTTPSPort}} {
		if f.port < 1 || f.port > 65535 {
			errs = append(errs, validate.FieldError{Field: f.field, Code: "invalid", Message: "port must be between 1 and 65535"})
			continue
		}
		if !pp.Enabled {
			continue
		}
		if what, ok := reserved[f.port]; ok {
			errs = append(errs, validate.FieldError{Field: f.field, Code: "conflict", Message: fmt.Sprintf("port %d is used by Corvus (%s)", f.port, what)})
			continue
		}
		for _, st := range streams {
			if st.IncomingPort == f.port {
				errs = append(errs, validate.FieldError{Field: f.field, Code: "conflict", Message: fmt.Sprintf("port %d is already used by stream #%d", f.port, st.ID)})
				break
			}
		}
	}
	// Streams that accept the PROXY protocol use the same trusted list, also while the
	// HTTP/HTTPS listeners are off (any stream: a disabled one may be enabled later;
	// while they are on, the list is required below anyway).
	if !pp.Enabled && err == nil && len(trusted) == 0 {
		for _, st := range streams {
			if st.ProxyProtocolIn {
				errs = append(errs, validate.FieldError{Field: "proxy_protocol.trusted", Code: "required",
					Message: fmt.Sprintf("stream #%d accepts the PROXY protocol from these sources", st.ID)})
				break
			}
		}
	}
	if !pp.Enabled {
		return errs
	}
	if pp.HTTPPort == pp.HTTPSPort {
		errs = append(errs, validate.FieldError{Field: "proxy_protocol.https_port", Code: "conflict", Message: "the HTTP and HTTPS ports must differ"})
	}
	if err == nil && len(trusted) == 0 {
		errs = append(errs, validate.FieldError{Field: "proxy_protocol.trusted", Code: "required",
			Message: "add the address of the tunnel or load balancer that sends the PROXY protocol header"})
	}
	return errs
}

// ReservedPorts are the container ports Corvus itself listens on: streams may not use them.
func (p Paths) ReservedPorts() map[int]string {
	out := map[int]string{}
	for _, r := range []struct {
		port int
		what string
	}{{p.HTTPPort, "HTTP"}, {p.HTTPSPort, "HTTPS"}, {p.StatusPort, "gateway status"}, {p.ACMEPort, "ACME challenges"},
		{p.AdminPort, "admin console"}, {p.RedisPort, "access-queue store (Valkey)"}, {p.HealthPort, "health checks"},
		{p.PPHTTPPort, "PROXY protocol HTTP"}, {p.PPHTTPSPort, "PROXY protocol HTTPS"}} {
		if r.port > 0 {
			out[r.port] = r.what
		}
	}
	return out
}

// CertDir is where certificate files for a certificate id live.
func (p Paths) CertDir(id int64) string {
	return filepath.ToSlash(filepath.Join(p.DataDir, "certs", fmt.Sprint(id)))
}

type Compiler struct {
	P Paths
	// Lists stores the range files of IP lists (nil: <DataDir>/lists, without the cache
	// of verified files).
	Lists *ipset.Dir
	// Cloudflare returns the trusted Cloudflare edge ranges (IPv4 + IPv6).
	Cloudflare func(ctx context.Context, s *store.Store) []string
	// Bundle returns the active managed rule bundle (body signatures); nil = built-in.
	Bundle func() *sigs.Bundle
	// Hosts returns static name → IP entries (e.g. StaticHosts("/etc/hosts")); forward
	// hosts found there are rendered as their address. nil = none.
	Hosts func() map[string]string
	// HostGateway returns the Docker host's address (see HostGateway); loopback forward
	// hosts are rendered with it. "" or nil = loopback stays loopback.
	HostGateway func() string
	// Self reports whether a forward host (name or address, as entered) refers to this
	// container, where the admin console runs (e.g. its container name). nil = SelfHost.
	Self func(host string) bool
}

// self returns the Self check in use.
func (c *Compiler) self() func(string) bool {
	if c.Self != nil {
		return c.Self
	}
	return SelfHost
}

type hostView struct {
	store.ProxyHost
	Room *store.Waitroom
	// RoomEndpoints is the room the host is attached to, also while it is disabled, so
	// visitors still on the waiting page learn that they can go in.
	RoomEndpoints   *store.Waitroom
	CertDir         string
	HasRootLocation bool
	OwnLocations    bool   // the advanced configuration defines locations of its own
	Upstream        string // forward host address (see upstreamAddr)
	Host            target // the host's forward host
	Root            target // what `location /` (and the access queue location) proxies to
	Locations       []target
	LocUpstreams    []target   // upstream blocks of the custom locations (including "/")
	OwnAccessLog    bool       // the advanced configuration sets access_log (keep it working)
	RateLimit       *limitView // nil = no rate limit
	AccessFile      string
	BackendCAFile   string // CAs a verified HTTPS backend must chain to
	Cloudflare      []string
	TrustedProxies  []string
	RealIPHeader    string
	ErrorCodes      []int  // upstream errors answered with the error page (see UpstreamErrorCodes)
	UploadLimit     string // client_max_body_size for the server ("" = global default)
	// CompressionOff are the "<algorithm> off;" directives of a host that turned
	// compression off (see compressionOff).
	CompressionOff []string
	// HTTP3On: the host is served over HTTP/3 too (see http3On).
	HTTP3On    bool
	ServesPage bool // the host serves a static page (Root.PageFile), no forward host
	P          Paths
}

// ServerAuth and ServerQueue report whether Basic auth and an access queue on "/" apply
// at server level: the advanced configuration defines locations of its own, which have
// no guard (its "location /" replaces the generated one, and a regular-expression
// location such as "location ~ ." takes requests over from it), so the protections the
// host has must not silently stop there. The gateway's own locations (ACME, challenge,
// login page, error pages, waiting room) then opt out; the generated and custom
// locations keep their own guard, which replaces the server-level one.
func (v hostView) ServerAuth() bool { return v.OwnLocations && v.AccessFile != "" }
func (v hostView) ServerQueue() bool {
	return v.OwnLocations && v.Room != nil && v.WaitroomPath == "/"
}

// OwnServer reports whether the host's advanced configuration sets a directive at server
// level itself: a server-level protection leaves it to the operator (nginx rejects a
// second one in the same block).
func (v hostView) OwnServer(name string) bool { return topLevelDirective(v.AdvancedConfig, name) }

// target is an upstream block and how a location proxies to it: the host's forward
// host or a custom location.
type target struct {
	Prefix    string   // custom location path ("" = the host's forward host)
	Name      string   // upstream block name
	Scheme    string   // http | https
	Addr      string   // server address (see upstreamAddr); of the first server in a pool
	Servers   []server // servers of the upstream block (several: a backend pool)
	Path      string   // forward path replacing the location prefix ("" = URI unchanged)
	Websocket bool
	// Console: the target is the admin console itself (its port on loopback, the Docker
	// host loopback is mapped to, or this container), so the request carries the gateway
	// key that lets the console trust X-Forwarded-For (see api.ConsoleProxies). Other
	// upstreams never receive the key.
	Console bool
	// UpstreamTimeoutS is the host's upstream read/send timeout (nil = default).
	UpstreamTimeoutS *int
	ErrorCodes       []int
	RateLimit        *limitView
	Advanced         string // location advanced configuration
	// CompressionOff: "brotli off;" / "zstd off;" after a location advanced configuration
	// that has "gzip off;" (see Paths.locationCompressionOff).
	CompressionOff []string
	// OwnConnectTimeout: the host's advanced configuration sets proxy_connect_timeout.
	OwnConnectTimeout bool
	// PageFile: instead of proxying, the location serves this page (a host that serves
	// a static page) with PageStatus; PageHost: the page has the host name marker.
	PageFile   string
	PageStatus int
	PageHost   bool
	// Verify: the host checks the certificate of its HTTPS backends (store.BackendTLS).
	// VerifyName is the name expected in it ("" = Addr), CAFile the trusted CAs and
	// ConsoleCert the console's self-signed certificate (see Paths.ConsoleCert);
	// HostAdvanced is the host's advanced configuration (server level).
	Verify       bool
	VerifyName   string
	CAFile       string
	OwnCA        bool // CAFile is the host's own bundle
	OwnName      bool // VerifyName is the host's own setting
	ConsoleCert  string
	HostAdvanced string
}

// consoleVerified reports whether the target is the admin console with its self-signed
// default certificate and the host has no settings of its own for the check: the
// gateway then trusts exactly that certificate, under the name it always carries.
func (t target) consoleVerified() bool {
	return t.Verify && t.Console && t.ConsoleCert != "" && !t.OwnCA && !t.OwnName
}

// TLSName is the name sent as SNI to an HTTPS backend and, when the certificate is
// verified, the name it must be issued for.
func (t target) TLSName() string {
	switch {
	case t.consoleVerified():
		return "localhost"
	case t.Verify && t.VerifyName != "":
		return t.VerifyName
	}
	return t.Addr
}

// VerifyDirectives are the nginx directives that make the gateway check an HTTPS
// backend's certificate before the request is sent (none while the host has
// verification off: the location then inherits whatever the advanced configuration
// sets, as before). A directive the operator's advanced configuration sets itself, in
// the location or for the whole host, is left to it (nginx rejects a second one in the
// same block, and the host-wide one would silently lose).
func (t target) VerifyDirectives() []string {
	if !t.Verify || t.Scheme != "https" {
		return nil
	}
	ca := t.CAFile
	if t.consoleVerified() {
		ca = t.ConsoleCert
	}
	var out []string
	for _, d := range [][2]string{
		{"proxy_ssl_verify", "on"},
		{"proxy_ssl_verify_depth", strconv.Itoa(backendVerifyDepth)},
		{"proxy_ssl_trusted_certificate", ca},
		{"proxy_ssl_protocols", "TLSv1.2 TLSv1.3"},
	} {
		if topLevelDirective(t.Advanced, d[0]) || topLevelDirective(t.HostAdvanced, d[0]) {
			continue
		}
		out = append(out, d[0]+" "+d[1]+";")
	}
	return out
}

// server is one server line of an upstream block.
type server struct {
	Addr    string
	Port    int
	Resolve bool
}

// Passive failover of a backend pool: a backend that failed poolMaxFails times within
// poolFailTimeout is skipped for poolFailTimeout, then tried again.
const (
	poolMaxFails    = 3
	poolFailTimeout = "30s"
)

// Pool reports whether the upstream block has several servers (round-robin).
func (t target) Pool() bool { return len(t.Servers) > 1 }

// Zone reports whether the upstream block needs a shared memory zone: for run-time
// resolution, and for a pool so that all workers share its backends' failure state.
func (t target) Zone() bool {
	if t.Pool() {
		return true
	}
	for _, s := range t.Servers {
		if s.Resolve {
			return true
		}
	}
	return false
}

// ServerParams are the parameters of every server line: a single server keeps no
// failure state (every request tries it); pool backends are skipped after failures.
func (t target) ServerParams() string {
	if t.Pool() {
		return fmt.Sprintf("max_fails=%d fail_timeout=%s", poolMaxFails, poolFailTimeout)
	}
	return "max_fails=0"
}

// wsTimeoutS is the upstream read/send timeout with WebSocket on when the host sets
// none: upgraded connections (and event streams) stay open while idle.
const wsTimeoutS = 3600

// TimeoutS is the upstream read/send timeout in seconds (0 = nginx default, 60 s): the
// host's value as set, or wsTimeoutS with WebSocket on.
func (t target) TimeoutS() int {
	switch {
	case t.UpstreamTimeoutS != nil:
		return *t.UpstreamTimeoutS
	case t.Websocket:
		return wsTimeoutS
	}
	return 0
}

// OwnReadTimeout and OwnSendTimeout report whether the location's or the host's advanced
// configuration sets the timeout itself, so the generated one is left out: in the same
// block nginx rejects a second one ("directive is duplicate"), and a generated one in the
// location would silently override the host's server-level value (the operator's value
// wins, as with proxy_connect_timeout, client_max_body_size and gzip).
func (t target) OwnReadTimeout() bool {
	return topLevelDirective(t.Advanced, "proxy_read_timeout") || topLevelDirective(t.HostAdvanced, "proxy_read_timeout")
}
func (t target) OwnSendTimeout() bool {
	return topLevelDirective(t.Advanced, "proxy_send_timeout") || topLevelDirective(t.HostAdvanced, "proxy_send_timeout")
}

// poolConnectTimeout is the connect timeout towards a backend pool: a backend that does
// not answer (rather than refusing the connection) delays the request only this long
// before it goes to the next backend (the global default is 10 s).
const poolConnectTimeout = "3s"

// ConnectTimeout is the proxy_connect_timeout of the location ("" = the global one): the
// shorter poolConnectTimeout for a pool, unless the host's or the location's advanced
// configuration sets the timeout itself (the operator's value wins, and nginx rejects a
// second one in the same block).
func (t target) ConnectTimeout() string {
	if !t.Pool() || t.OwnConnectTimeout || topLevelDirective(t.Advanced, "proxy_connect_timeout") {
		return ""
	}
	return poolConnectTimeout
}

// targets builds the host's upstream targets: its forward host, the custom locations,
// and the target of the root location (a custom location "/" replaces the forward host).
func (v *hostView) targets(static map[string]string, hostGW string, self func(string) bool) {
	mk := func(name, scheme, host string, port int) target {
		addr := upstreamAddr(host, static, hostGW)
		return target{Name: name, Scheme: scheme, Addr: addr,
			Servers:   []server{{Addr: addr, Port: port, Resolve: !isIP(addr)}},
			Console:   v.P.AdminPort > 0 && port == v.P.AdminPort && consoleAddr(host, addr, hostGW, self),
			Websocket: v.Websocket, UpstreamTimeoutS: v.UpstreamTimeoutS, ErrorCodes: v.ErrorCodes, RateLimit: v.RateLimit,
			Verify: scheme == "https" && v.BackendTLS.Verify, VerifyName: v.verifyName(host), CAFile: v.BackendCAFile,
			OwnCA: v.BackendTLS.CA != "", OwnName: v.BackendTLS.Name != "", ConsoleCert: v.P.ConsoleCert, HostAdvanced: v.AdvancedConfig}
	}
	if v.ServesPage {
		// no upstream block: "/" (and a protected access queue path) serve the page
		v.Root = v.Host
		v.addLocations(mk)
		return
	}
	v.Host = mk(fmt.Sprintf("corvus_up_%d", v.ID), v.ForwardScheme, v.ForwardHost, v.ForwardPort)
	for _, e := range v.ExtraTargets {
		addr := upstreamAddr(e.ForwardHost, static, hostGW)
		v.Host.Servers = append(v.Host.Servers, server{Addr: addr, Port: e.ForwardPort, Resolve: !isIP(addr)})
		// the gateway key goes to the console only, never to a pool with other backends
		if !(v.P.AdminPort > 0 && e.ForwardPort == v.P.AdminPort && consoleAddr(e.ForwardHost, addr, hostGW, self)) {
			v.Host.Console = false
		}
	}
	v.Host.OwnConnectTimeout = topLevelDirective(v.AdvancedConfig, "proxy_connect_timeout")
	v.Upstream = v.Host.Addr
	v.Root = v.Host
	v.addLocations(mk)
}

// verifyName is the name a verified backend's certificate must carry: the host's own
// setting, else the forward host as entered when that is a name (a name from the
// static hosts file is rendered as its address, but the certificate has the name);
// "" = the rendered address.
func (v *hostView) verifyName(host string) string {
	if v.BackendTLS.Name != "" {
		return v.BackendTLS.Name
	}
	if !isIP(host) && !isLoopback(host) {
		return host
	}
	return ""
}

// addLocations adds the targets of the custom locations; a location "/" replaces the
// root target.
func (v *hostView) addLocations(mk func(name, scheme, host string, port int) target) {
	for i, l := range v.ProxyHost.Locations {
		t := mk(fmt.Sprintf("corvus_up_%d_%d", v.ID, i+1), l.ForwardScheme, l.ForwardHost, l.ForwardPort)
		t.Prefix, t.Path, t.Advanced = l.Path, l.ForwardPath, l.AdvancedConfig
		t.CompressionOff = v.P.locationCompressionOff(l.AdvancedConfig)
		if topLevelDirective(l.AdvancedConfig, "error_page") {
			t.ErrorCodes = nil // keep the operator's error_page (see the host's advanced config)
		}
		v.LocUpstreams = append(v.LocUpstreams, t)
		if l.Path == "/" {
			v.Root = t
		} else {
			v.Locations = append(v.Locations, t)
		}
	}
}

// consoleAddr reports whether a forward host (as entered, and as rendered) is where the
// admin console listens: loopback (this container, or the Docker host it is mapped to),
// the Docker host's address, or this container.
func consoleAddr(host, addr, hostGW string, self func(string) bool) bool {
	if isLoopback(host) || isLoopback(addr) || (hostGW != "" && strings.Trim(addr, "[]") == hostGW) {
		return true
	}
	return self != nil && self(host)
}

// UpstreamErrorCodes are the nginx-generated upstream errors (connection refused,
// timeouts, invalid responses) answered with the error page. Responses the upstream
// itself sends with these codes are passed through unchanged (no proxy_intercept_errors).
var UpstreamErrorCodes = []int{502, 503, 504}

// limitView is what the rate limit policies of a proxy host render: its own policy and
// its path policies, all in every location of the host (a path policy's key is empty
// for other paths, so it counts nothing there). They share one response status and
// observe mode (nginx sets both per location; validate.RateLimitsCompatible).
type limitView struct {
	StatusCode int
	DryRun     bool
	Reqs       []limitReq  // limit_req directives
	Conns      []limitConn // limit_conn directives
	Paths      []limitPath // path policies (zones declared in the host file)
}

type limitReq struct{ Zone, Args string }

type limitConn struct {
	Zone string
	Max  int
}

// limitPath is a path policy: its key ($corvus_rlp<host>_<n>_key) is the client for
// requests under Path (case-insensitive, at a segment boundary, ";" parameters too, as
// the access queue path) not exempt from the policy and not allowed by a security rule.
type limitPath struct {
	N      int
	Path   string
	Policy *store.RateLimit
}

// rateLimitView builds the host's limitView (nil without an enabled policy). Policies
// that are not enabled limit nothing.
func rateLimitView(h *store.ProxyHost, byID map[int64]*store.RateLimit) (*limitView, error) {
	var list []*store.RateLimit
	v := &limitView{}
	if h.RateLimitID != nil {
		if rl := byID[*h.RateLimitID]; rl != nil {
			list = append(list, rl)
			v.Reqs = append(v.Reqs, limitReq{Zone: fmt.Sprintf("corvus_rl%d", rl.ID), Args: rl.BurstArgs()})
			if rl.MaxConnections > 0 {
				v.Conns = append(v.Conns, limitConn{Zone: fmt.Sprintf("corvus_cl%d", rl.ID), Max: rl.MaxConnections})
			}
		}
	}
	for i, p := range h.RateLimitPaths {
		rl := byID[p.RateLimitID]
		if rl == nil {
			continue
		}
		list = append(list, rl)
		v.Paths = append(v.Paths, limitPath{N: i, Path: p.Path, Policy: rl})
		v.Reqs = append(v.Reqs, limitReq{Zone: fmt.Sprintf("corvus_rlp%d_%d", h.ID, i), Args: rl.BurstArgs()})
		if rl.MaxConnections > 0 {
			v.Conns = append(v.Conns, limitConn{Zone: fmt.Sprintf("corvus_clp%d_%d", h.ID, i), Max: rl.MaxConnections})
		}
	}
	if len(list) == 0 {
		return nil, nil
	}
	if err := validate.RateLimitsCompatible(list); err != nil {
		return nil, err
	}
	v.StatusCode, v.DryRun = list[0].StatusCode, list[0].DryRun
	return v, nil
}

// errorCodes leaves out a code a rate limit policy answers with: that status keeps
// its own error_page (@corvus_limited).
func errorCodes(rl *limitView) []int {
	var out []int
	for _, c := range UpstreamErrorCodes {
		if rl == nil || rl.StatusCode != c {
			out = append(out, c)
		}
	}
	return out
}

// customPages validates the stored custom pages and writes them into the version
// directory (pages/), so they are tested, activated and rolled back with the rest of
// the configuration. Built-in pages are referenced from the HTML directory.
func (c *Compiler) customPages(ctx context.Context, s *store.Store, dir string, rules *rulesFile) error {
	pages, err := s.CustomPages(ctx)
	if err != nil {
		return err
	}
	for _, p := range []struct {
		field, html, file string
		target            *string
	}{
		{"block", pages.Block, "blocked.html", &rules.BlockPage},
		{"error", pages.Error, "error.html", &rules.ErrorPage},
	} {
		if p.html == "" {
			continue
		}
		if err := validate.CustomPage(p.field, p.html); err != nil {
			return fmt.Errorf("custom %s page: %w", p.field, err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "pages"), 0o755); err != nil {
			return err
		}
		file := filepath.Join(dir, "pages", p.file)
		if err := os.WriteFile(file, []byte(p.html), 0o644); err != nil {
			return err
		}
		*p.target = filepath.ToSlash(file)
	}
	return nil
}

type mainView struct {
	Dir        string
	Name       string // version directory name, served on the status port
	P          Paths
	Hosts      int
	Redirects  int
	Streams    int // enabled streams; the stream {} block is rendered only when > 0
	RateLimits []store.RateLimit
	// The attack-pattern map ($corvus_exploit), from internal/detections.
	ExploitPatterns []detections.Pattern
	Unknown         store.UnknownHosts // what the HTTP default server answers (validated)
	// PPTrusted may send a PROXY protocol header with the client address (used only
	// with the PROXY protocol listeners, P.PPHTTPPort). Not the general trusted proxies:
	// those are trusted for X-Forwarded-For.
	PPTrusted []string
	// HTTP3Hosts is the number of proxy hosts served over HTTP/3: with none, nothing
	// HTTP/3-related is rendered (no UDP socket).
	HTTP3Hosts int
}

type redirectView struct {
	store.RedirectionHost
	CertDir         string
	HasRootLocation bool
	RuleKey         string
	Target          string
	P               Paths
}

type policyRoom struct {
	Capacity  int    `json:"capacity"`
	ActiveTTL int    `json:"active_ttl"`
	GrantTTL  int    `json:"grant_ttl"`
	QueueTTL  int    `json:"queue_ttl"`
	Refresh   int    `json:"refresh"`
	AdmitRate int    `json:"admit_rate"`
	Fail      string `json:"fail"`
	MaxQueue  int    `json:"max_queue"`
	MaxNewIP  int    `json:"max_new_per_ip"`
	BindIP    bool   `json:"bind_ip"`
	Enabled   bool   `json:"enabled"`
}

// policyFile is policy.json.
type policyFile struct {
	Waitrooms map[string]policyRoom `json:"waitrooms"`
}

// Render writes a complete configuration into dir (which must not exist yet).
func (c *Compiler) Render(ctx context.Context, s *store.Store, dir string) error {
	network, err := s.Network(ctx)
	if err != nil {
		return err
	}
	if _, err := netcfg.NormalizeTrustedCIDRs(network.TrustedProxies); err != nil {
		return fmt.Errorf("network settings: %w", err)
	}
	if !validate.RealIPHeader(network.RealIPHeader) {
		return fmt.Errorf("network settings: invalid real IP header")
	}
	var ppTrusted []string
	if network.ProxyProtocol.Enabled {
		if err := CheckProxyProtocol(c.P, network.ProxyProtocol, nil).OrNil(); err != nil {
			return fmt.Errorf("network settings: %w", err)
		}
		ppTrusted, _ = netcfg.NormalizeTrustedCIDRs(network.ProxyProtocol.Trusted)
	}
	// The PROXY protocol listeners are part of the rendered configuration (Paths).
	cc := *c
	cc.P = c.P.WithNetwork(network)
	c = &cc

	hosts, err := s.ListProxyHosts(ctx)
	if err != nil {
		return err
	}
	rooms, err := s.ListWaitrooms(ctx)
	if err != nil {
		return err
	}
	byID := map[int64]*store.Waitroom{}
	policy := policyFile{Waitrooms: map[string]policyRoom{}}
	for i := range rooms {
		r := &rooms[i]
		byID[r.ID] = r
		// Every room is published so status endpoints keep working while a room is disabled.
		rc := *r
		if err := validate.Waitroom(&rc); err != nil {
			return fmt.Errorf("access queue %d: %w", r.ID, err)
		}
		policy.Waitrooms[r.Name] = policyRoom{
			Capacity: r.Capacity, ActiveTTL: r.ActiveTTL, GrantTTL: r.GrantTTL, QueueTTL: r.QueueTTL,
			Refresh: r.Refresh, AdmitRate: r.AdmitRate, Fail: r.FailMode,
			MaxQueue: r.MaxQueue, MaxNewIP: r.MaxNewIP, BindIP: r.BindIP, Enabled: r.Enabled,
		}
	}

	limits, err := s.ListRateLimits(ctx)
	if err != nil {
		return err
	}
	limitByID := map[int64]*store.RateLimit{}
	var enabledLimits []store.RateLimit
	for i := range limits {
		rc := limits[i]
		if err := validate.RateLimit(&rc); err != nil {
			return fmt.Errorf("rate limit %d: %w", limits[i].ID, err)
		}
		if _, err := netcfg.NormalizeTrustedCIDRs(limits[i].ExemptCIDRs); err != nil {
			return fmt.Errorf("rate limit %d: %w", limits[i].ID, err)
		}
		if limits[i].Enabled {
			limitByID[limits[i].ID] = &limits[i]
			enabledLimits = append(enabledLimits, limits[i])
		}
	}
	acls, err := s.ListAccessLists(ctx)
	if err != nil {
		return err
	}
	aclByID := map[int64]*store.AccessList{}
	for i := range acls {
		if len(acls[i].Users) == 0 {
			continue // nothing to enforce (IP rules live in security rules)
		}
		ac := acls[i]
		if err := validate.AccessList(&ac); err != nil {
			return fmt.Errorf("access list %d: %w", acls[i].ID, err)
		}
		for _, u := range acls[i].Users {
			if strings.ContainsAny(u.PasswordHash, ":\n\r") || !htpasswdHash(u.PasswordHash) {
				return fmt.Errorf("access list %d: invalid password hash", acls[i].ID)
			}
		}
		aclByID[acls[i].ID] = &acls[i]
	}
	unknown, err := s.UnknownHosts(ctx)
	if err != nil {
		return err
	}
	if err := validate.UnknownHosts(&unknown); err != nil {
		return fmt.Errorf("unknown host setting: %w", err)
	}
	var cf []string
	if c.Cloudflare != nil {
		cf = c.Cloudflare(ctx, s)
	}

	for _, d := range []string{"hosts", "access"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			return err
		}
	}
	slash := filepath.ToSlash(dir)

	redirects, err := s.ListRedirectionHosts(ctx)
	if err != nil {
		return err
	}
	rules, err := c.rulePolicy(ctx, s, hosts, redirects)
	if err != nil {
		return err
	}
	if err := c.customPages(ctx, s, dir, rules); err != nil {
		return err
	}

	var static map[string]string
	if c.Hosts != nil {
		static = c.Hosts()
	}
	hostGW := ""
	if c.HostGateway != nil {
		hostGW = c.HostGateway()
	}

	n, nh3 := 0, 0
	for _, h := range hosts {
		if !h.Enabled {
			continue
		}
		// Defense in depth: never render a host that would not pass validation.
		hc := h
		if err := validate.ProxyHost(&hc); err != nil {
			return fmt.Errorf("proxy host %d: %w", h.ID, err)
		}
		v := hostView{ProxyHost: hc, P: c.P, HasRootLocation: validate.HasRootLocation(hc.AdvancedConfig),
			OwnLocations: hasOwnLocation(hc.AdvancedConfig)}
		// only a server-level access_log replaces the inherited one; one inside a location
		// (e.g. "location /health { access_log off; }") or in a comment does not
		v.OwnAccessLog = topLevelDirective(hc.AdvancedConfig, "access_log")
		// Upload size and gzip are server-level directives: an advanced configuration that
		// sets them itself (common in NPM setups) keeps its own (nginx rejects duplicates).
		if hc.MaxUploadMB != nil && !topLevelDirective(hc.AdvancedConfig, "client_max_body_size") {
			v.UploadLimit = "0"
			if *hc.MaxUploadMB > 0 {
				v.UploadLimit = fmt.Sprintf("%dm", *hc.MaxUploadMB)
			}
		}
		v.CertDir = c.certDir(hc.CertificateID)
		v.CompressionOff = c.P.compressionOff(&hc)
		if v.HTTP3On = c.P.http3On(&hc, v.CertDir); v.HTTP3On {
			nh3++
		}
		if hc.WaitroomID != nil {
			if r := byID[*hc.WaitroomID]; r != nil {
				v.RoomEndpoints = r
				if r.Enabled {
					v.Room = r
				}
			}
		}
		if v.RateLimit, err = rateLimitView(&hc, limitByID); err != nil {
			return fmt.Errorf("proxy host %d: %w", hc.ID, err)
		}
		// Advanced configuration with its own error_page (common in NPM setups) keeps
		// it: a location-level error_page would override the server-level one.
		if !topLevelDirective(hc.AdvancedConfig, "error_page") {
			v.ErrorCodes = errorCodes(v.RateLimit)
		}
		if hc.IsPage() {
			file, err := writeStaticPage(dir, &hc)
			if err != nil {
				return err
			}
			v.ServesPage = true
			v.Host = target{PageFile: file, PageStatus: hc.Page.Status, PageHost: hc.Page.Template != store.PageCustom}
		}
		if hc.BackendTLS.Verify {
			if v.BackendCAFile, err = c.backendCA(dir, &hc); err != nil {
				return err
			}
		}
		v.targets(static, hostGW, c.self())
		upstreams := v.LocUpstreams
		if !v.ServesPage {
			upstreams = append([]target{v.Host}, upstreams...)
		}
		for _, t := range upstreams {
			for _, sv := range t.Servers {
				if why := c.P.InternalTarget(sv.Addr, sv.Port); why != "" {
					return fmt.Errorf("proxy host %d: %s", h.ID, why)
				}
			}
		}
		if hc.AccessListID != nil {
			if a := aclByID[*hc.AccessListID]; a != nil {
				file := filepath.Join(dir, "access", fmt.Sprintf("%d.htpasswd", a.ID))
				if err := writeHtpasswd(file, a.Users); err != nil {
					return err
				}
				v.AccessFile = filepath.ToSlash(file)
			}
		}
		switch hc.ClientIP {
		case "cloudflare":
			v.Cloudflare = cf
		case "trusted_proxies":
			v.TrustedProxies, v.RealIPHeader = network.TrustedProxies, network.RealIPHeader
		}
		if err := writeTemplate(filepath.Join(dir, "hosts", fmt.Sprintf("%d.conf", h.ID)), "host.conf.tmpl", v); err != nil {
			return err
		}
		n++
	}

	nr := 0
	for _, h := range redirects {
		if !h.Enabled {
			continue
		}
		hc := h
		if err := validate.RedirectionHost(&hc); err != nil {
			return fmt.Errorf("redirection host %d: %w", h.ID, err)
		}
		v := redirectView{RedirectionHost: hc, P: c.P, HasRootLocation: validate.HasRootLocation(hc.AdvancedConfig),
			RuleKey: redirectRuleKey(hc.ID), Target: redirectTarget(hc), CertDir: c.certDir(hc.CertificateID)}
		if err := writeTemplate(filepath.Join(dir, "hosts", fmt.Sprintf("redirect-%d.conf", h.ID)), "redirect.conf.tmpl", v); err != nil {
			return err
		}
		nr++
	}

	ns, err := c.renderStreams(ctx, s, dir, static, hostGW, network.ProxyProtocol)
	if err != nil {
		return err
	}

	rj, _ := json.Marshal(rules)
	if err := os.WriteFile(filepath.Join(dir, "rules.json"), rj, 0o644); err != nil {
		return err
	}
	pj, _ := json.MarshalIndent(policy, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "policy.json"), pj, 0o644); err != nil {
		return err
	}
	return writeTemplate(filepath.Join(dir, "nginx.conf"), "nginx.conf.tmpl", mainView{Dir: slash, Name: filepath.Base(dir), P: c.P, Hosts: n, Redirects: nr, Streams: ns, RateLimits: enabledLimits, ExploitPatterns: detections.ExploitPatterns(), Unknown: unknown, PPTrusted: ppTrusted, HTTP3Hosts: nh3})
}

// backendCA returns the file with the CAs the host's verified HTTPS backends must chain
// to: the host's own bundle, written into the version directory (tested, activated and
// rolled back with the rest of the configuration), else the public CAs.
func (c *Compiler) backendCA(dir string, h *store.ProxyHost) (string, error) {
	if h.BackendTLS.CA == "" {
		if c.P.CABundle != "" {
			return c.P.CABundle, nil
		}
		return DefaultCABundle, nil
	}
	if err := os.MkdirAll(filepath.Join(dir, "backend-ca"), 0o755); err != nil {
		return "", err
	}
	file := filepath.Join(dir, "backend-ca", fmt.Sprintf("%d.pem", h.ID))
	if err := os.WriteFile(file, []byte(h.BackendTLS.CA), 0o644); err != nil {
		return "", err
	}
	return filepath.ToSlash(file), nil
}

// certDir returns the certificate directory for id, or "" while its files don't exist
// yet (an ACME order may still be pending): TLS is enabled once they do.
func (c *Compiler) certDir(id *int64) string {
	if id == nil {
		return ""
	}
	dir := c.P.CertDir(*id)
	if _, err := os.Stat(filepath.Join(filepath.FromSlash(dir), "fullchain.pem")); err != nil {
		return ""
	}
	return dir
}

// redirectTarget is the URL a redirection host answers with ($scheme keeps the
// request's scheme; $request_uri keeps path and query).
func redirectTarget(h store.RedirectionHost) string {
	scheme := h.ForwardScheme
	if scheme == "auto" {
		scheme = "$scheme"
	}
	t := scheme + "://" + h.ForwardDomain
	if h.PreservePath {
		t = strings.TrimRight(t, "/") + "$request_uri"
	}
	return t
}

func writeTemplate(path, name string, data any) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if err := tmpl.ExecuteTemplate(f, name, data); err != nil {
		f.Close()
		return fmt.Errorf("render %s: %w", name, err)
	}
	return f.Close()
}

// htpasswdHash reports whether h is a hash format the gateway accepts: bcrypt (current)
// or apr1 (created by earlier versions). Plain text and other crypt formats are refused.
func htpasswdHash(h string) bool {
	for _, p := range []string{"$2a$", "$2b$", "$2y$", "$apr1$"} {
		if strings.HasPrefix(h, p) {
			return true
		}
	}
	return false
}

// writeHtpasswd writes an nginx auth_basic user file (bcrypt or apr1 hashes).
func writeHtpasswd(path string, users []store.AccessListUser) error {
	if _, err := os.Stat(path); err == nil {
		return nil // shared by several hosts
	}
	var b strings.Builder
	for _, u := range users {
		b.WriteString(u.Username + ":" + u.PasswordHash + "\n")
	}
	// password hashes: only the gateway (same user) reads them
	return os.WriteFile(path, []byte(b.String()), 0o600)
}
