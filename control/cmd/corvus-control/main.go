// Command corvus-control is the Corvus control plane: it owns the configuration
// database, renders and deploys gateway configuration, supervises the OpenResty data
// plane and serves the admin UI/API. In the corvus container PID 1 is the same binary
// acting as a small supervisor that runs it as a child (supervisor_linux.go).
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"encoding/base64"

	"corvus/control/internal/acme"
	"corvus/control/internal/alerts"
	"corvus/control/internal/api"
	"corvus/control/internal/auth"
	"corvus/control/internal/autoban"
	"corvus/control/internal/backup"
	"corvus/control/internal/certs"
	"corvus/control/internal/compiler"
	"corvus/control/internal/deploy"
	"corvus/control/internal/feeds"
	"corvus/control/internal/gateway"
	"corvus/control/internal/geoip"
	"corvus/control/internal/health"
	"corvus/control/internal/history"
	"corvus/control/internal/ipset"
	"corvus/control/internal/live"
	"corvus/control/internal/netcfg"
	"corvus/control/internal/scenario"
	"corvus/control/internal/signin"
	"corvus/control/internal/sigs"
	"corvus/control/internal/store"
	"corvus/control/internal/traffic"
	"corvus/control/internal/underattack"
	"corvus/control/internal/update"
	"corvus/control/internal/validate"
	"corvus/control/internal/webui"
)

var version = "dev"

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// secretEnv is env for settings that are (or contain) credentials: the database URL, the
// password of an external Redis, a preset setup token. The value comes from KEY or from
// the file named by KEY_FILE (a Docker or Kubernetes secret such as /run/secrets/db_url),
// so that it need not be written into the compose file or the container's environment;
// replacing the file and restarting the container rotates it. Setting both is an error,
// as is a file that cannot be read or is empty.
func secretEnv(key, def string) (string, error) {
	v := strings.TrimSpace(os.Getenv(key))
	file := strings.TrimSpace(os.Getenv(key + "_FILE"))
	switch {
	case file == "":
		if v == "" {
			return def, nil
		}
		return v, nil
	case v != "":
		return "", fmt.Errorf("%s and %s_FILE are both set: use one of them", key, key)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", key, err)
	}
	if v = strings.TrimSpace(string(b)); v == "" {
		return "", fmt.Errorf("%s_FILE: %s is empty", key, file)
	}
	return v, nil
}

// defaultResolver picks the DNS server nginx uses for forward hosts: Docker's embedded
// DNS (127.0.0.11) when the container is on a Docker network, otherwise the first
// nameserver of resolv.conf (e.g. 127.0.0.53 with network_mode: host).
func defaultResolver(resolvConf string) string {
	b, err := os.ReadFile(resolvConf)
	if err != nil {
		return "127.0.0.11"
	}
	first := ""
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		ip := net.ParseIP(f[1])
		if ip == nil {
			continue
		}
		if f[1] == "127.0.0.11" {
			return f[1]
		}
		if first == "" {
			if ip.To4() == nil {
				first = "[" + ip.String() + "]"
			} else {
				first = ip.String()
			}
		}
	}
	if first == "" {
		return "127.0.0.11"
	}
	return first
}

// resolverSetting turns CORVUS_RESOLVER into the server list of nginx's "resolver"
// directive: servers may be separated by spaces or commas, and an IPv6 address may be
// written without brackets. nginx refuses the whole configuration over one bad entry, so
// then the default is used instead, and a warning is logged. Empty also means the default.
func resolverSetting(raw, def string) string {
	return resolverList("CORVUS_RESOLVER", raw, def)
}

// resolverList is resolverSetting for any variable that takes a resolver list; key names it in
// the warning.
func resolverList(key, raw, def string) string {
	if raw == "" {
		return def
	}
	servers := strings.Fields(strings.ReplaceAll(raw, ",", " "))
	valid := len(servers) > 0
	for i, s := range servers {
		if strings.Contains(s, ":") && net.ParseIP(s) != nil {
			servers[i] = "[" + s + "]"
		} else if !validResolver(s) {
			valid = false
		}
	}
	if !valid {
		warnUnknownWord(key, raw, def, "IP addresses or host names, separated by spaces")
		return def
	}
	return strings.Join(servers, " ")
}

// acmeNameservers turns CORVUS_ACME_RESOLVER into the host:port list lego's DNS-01 checks
// use. It is read exactly like CORVUS_RESOLVER (resolverList: spaces or commas, IPv6 with
// or without brackets, optional port, one bad entry drops the whole value with a warning),
// then every server gets an explicit port and an IPv6 address its brackets once: lego adds
// ":53" to anything without a port, which turns "[2001:db8::1]" into "[[2001:db8::1]]:53".
// Empty (or invalid) gives nil: lego keeps the servers of /etc/resolv.conf.
func acmeNameservers(raw string) []string {
	var out []string
	for _, s := range strings.Fields(resolverList("CORVUS_ACME_RESOLVER", raw, "")) {
		host, port, err := net.SplitHostPort(s)
		if err != nil { // no port: a host name, an IPv4 address or "[ipv6]"
			host, port = strings.Trim(s, "[]"), "53"
		}
		out = append(out, net.JoinHostPort(host, port))
	}
	return out
}

// healthListen reads CORVUS_HEALTH_LISTEN, the address of the optional health listener
// (/healthz, /readyz): "host:port", ":port" or a bare port. Empty means off; a value that
// is not an address, or whose port Corvus already listens on (reserved: port -> use), is
// logged and leaves the listener off, so Corvus still starts.
func healthListen(raw string, reserved map[int]string) (addr string, port int) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0
	}
	if !strings.Contains(raw, ":") {
		raw = ":" + raw
	}
	_, p, err := net.SplitHostPort(raw)
	n, perr := strconv.ParseUint(p, 10, 16)
	if err != nil || perr != nil || n == 0 {
		warnUnknownWord("CORVUS_HEALTH_LISTEN", raw, "off", "an address such as :9200 or 127.0.0.1:9200")
		return "", 0
	}
	if what, ok := reserved[int(n)]; ok {
		// the health listener binds early: it would take the port from the gateway, the
		// admin console or Valkey, and the error would then name that listener instead
		slog.Warn("CORVUS_HEALTH_LISTEN uses a port Corvus already listens on; the health listener stays off",
			"value", raw, "port", n, "used_by", what)
		return "", 0
	}
	return raw, int(n)
}

// adminListenAddr reads CORVUS_ADMIN_LISTEN, the address of the admin console: "host:port",
// ":port" or a bare port. Unlike the health listener it has no fallback, because without
// the console nothing can be configured, so an invalid value stops startup.
func adminListenAddr(raw string) (addr string, port int, err error) {
	addr = strings.TrimSpace(raw)
	if !strings.Contains(addr, ":") {
		addr = ":" + addr
	}
	_, p, serr := net.SplitHostPort(addr)
	n, perr := strconv.ParseUint(p, 10, 16)
	if serr != nil || perr != nil || n == 0 {
		return "", 0, fmt.Errorf("CORVUS_ADMIN_LISTEN %q is not an address: use a port or host:port, such as :9443 or 127.0.0.1:9443", raw)
	}
	return addr, int(n), nil
}

// validResolver reports whether s is an IPv4 address, an IPv6 address in brackets or a
// host name, each with an optional port.
func validResolver(s string) bool {
	host := s
	if i := strings.LastIndex(s, ":"); i > strings.LastIndex(s, "]") {
		if port, err := strconv.ParseUint(s[i+1:], 10, 16); err != nil || port == 0 {
			return false
		}
		host = s[:i]
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		ip := host[1 : len(host)-1]
		return strings.Contains(ip, ":") && net.ParseIP(ip) != nil
	}
	if strings.Trim(host[strings.LastIndex(host, ".")+1:], "0123456789") == "" {
		// ends in a number: an IPv4 address, or a typo of one such as 1.1.1.999
		return net.ParseIP(host) != nil
	}
	// Compose service and container names may contain underscores, which validate.Domain
	// does not allow
	name := strings.ReplaceAll(strings.ToLower(host), "_", "-")
	return !strings.HasPrefix(name, "*") && validate.Domain(name)
}

// ipv6Settings turns CORVUS_IPV6 into the gateway's IPv6 behaviour:
//   - "auto" (default): listen on IPv6 when the system has it; the resolver keeps
//     returning IPv4 addresses only.
//   - "on": always listen on IPv6, and let the resolver return IPv6 (AAAA) addresses
//     for forward hosts (IPv6-only upstreams).
//   - "off": IPv4 only.
//
// Docker bridge networks usually have IPv6 disabled; nginx then refuses to start if it
// is told to listen on [::], so "auto" checks first. Any other value also means "auto",
// and is logged as a warning.
func ipv6Settings(mode string, available func() bool) (listen, resolver bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "on", "1", "true", "yes":
		return true, true
	case "off", "0", "false", "no":
		return false, false
	case "", "auto":
	default:
		warnUnknownWord("CORVUS_IPV6", strings.TrimSpace(mode), "auto",
			"auto, on/1/true/yes or off/0/false/no")
	}
	return available(), false
}

// geoipDisabled reports whether CORVUS_GEOIP turns the country database downloads off.
// Only "off" (any case) does; any value other than "on" or "off" keeps them on and is
// logged as a warning.
func geoipDisabled() bool {
	raw := env("CORVUS_GEOIP", "on")
	switch strings.ToLower(raw) {
	case "off":
		return true
	case "on":
	default:
		warnUnknownWord("CORVUS_GEOIP", raw, "on", "on or off")
	}
	return false
}

// http3Allowed reads CORVUS_HTTP3: "on" (default) lets proxy hosts with HTTP/3 switched
// on be served over QUIC; "off" is the gateway-wide kill switch (no UDP socket at all,
// whatever the hosts say). Any other value keeps the default and is logged as a warning.
func http3Allowed(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "off":
		return false
	case "", "on":
	default:
		warnUnknownWord("CORVUS_HTTP3", strings.TrimSpace(raw), "on", "on or off")
	}
	return true
}

// http3Port reads CORVUS_HTTP3_PORT: the public UDP port browsers are told to use for
// HTTP/3 (Alt-Svc), when Docker publishes the container's UDP 443 on another port. Empty
// means def (the HTTPS port); a value that is not a port is logged and def used.
func http3Port(raw string, def int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		warnUnknownWord("CORVUS_HTTP3_PORT", raw, strconv.Itoa(def), "a port number from 1 to 65535")
		return def
	}
	return n
}

// http3ReloadDrain reads CORVUS_HTTP3_RELOAD_DRAIN for compiler.Paths.HTTP3ReloadDrain:
// how many seconds a worker that a reload shuts down may go on reading the QUIC socket for
// the HTTP/3 requests it is answering (1 to compiler.MaxHTTP3ReloadDrain). "off" or 0:
// workers never leave the socket, as in 1.12.2 and earlier
// (compiler.HTTP3ReloadDrainOff). Empty is the default (0); any other value is logged and
// the default used.
func http3ReloadDrain(raw string) int {
	raw = strings.ToLower(strings.TrimSpace(raw))
	switch raw {
	case "":
		return 0
	case "off", "0":
		return compiler.HTTP3ReloadDrainOff
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > compiler.MaxHTTP3ReloadDrain {
		warnUnknownWord("CORVUS_HTTP3_RELOAD_DRAIN", raw, strconv.Itoa(compiler.DefaultHTTP3ReloadDrain),
			"off or seconds from 1 to "+strconv.Itoa(compiler.MaxHTTP3ReloadDrain))
		return 0
	}
	return n
}

// compressionSetting reads CORVUS_COMPRESSION: the response compression algorithms the
// gateway offers, words out of gzip, br and zstd separated by spaces or commas ("off":
// none). Empty means the default, gzip only (Brotli and Zstandard are opt-in). A value
// with an unknown word is logged as a warning and the default used, so a typo never
// switches compression off.
func compressionSetting(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return compiler.DefaultCompression()
	}
	words := strings.FieldsFunc(strings.ToLower(raw), func(r rune) bool { return r == ' ' || r == ',' || r == '\t' })
	if len(words) == 1 && words[0] == "off" {
		return []string{}
	}
	out := []string{}
	for _, w := range words {
		if !compiler.KnownCompression(w) {
			warnUnknownWord("CORVUS_COMPRESSION", raw, strings.Join(compiler.DefaultCompression(), " "),
				"gzip, br and zstd separated by spaces or commas, or off")
			return compiler.DefaultCompression()
		}
		if !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

// loopbackMode returns CORVUS_LOOPBACK: "host" (default) or "container". The value is
// case-sensitive and only "container" changes anything; any other value keeps the
// default behaviour and is logged as a warning.
func loopbackMode() string {
	raw := env("CORVUS_LOOPBACK", "host")
	if raw != "host" && raw != "container" {
		warnUnknownWord("CORVUS_LOOPBACK", raw, "host", "host or container")
	}
	return raw
}

// warnUnknownWord logs that a setting which takes words has a value Corvus does not
// understand, in the same shape as the envBool warning.
func warnUnknownWord(key, value, def, accepted string) {
	slog.Warn("setting has a value Corvus does not understand; using the default",
		"key", key, "value", value, "default", def, "accepted", accepted)
}

// ipv6Available reports whether an interface has an IPv6 address and an IPv6 socket
// can be bound.
func ipv6Available() bool {
	b, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil || len(strings.TrimSpace(string(b))) == 0 {
		return false
	}
	l, err := net.Listen("tcp6", "[::]:0")
	if err != nil {
		return false
	}
	l.Close()
	return true
}

func envBool(key string, def bool) bool {
	raw := env(key, strconv.FormatBool(def))
	v, err := strconv.ParseBool(raw)
	if err != nil {
		slog.Warn("on/off setting is not true/false or 1/0; using the default",
			"key", key, "value", raw, "default", def, "accepted", "true/false or 1/0")
		return def
	}
	return v
}

func main() {
	if code, handled := command(os.Args[1:], os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}
	if len(os.Args) > 1 && os.Args[1] == "reset-admin" {
		os.Exit(resetAdmin(os.Args[2:], os.Stdout, os.Stderr))
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
	// In the container PID 1 becomes a small supervisor that keeps the gateway running
	// when corvus-control dies (supervisor_linux.go); corvus-control runs as its child.
	if code, ok := superviseIfWanted(os.Args); ok {
		os.Exit(code)
	}
	if err := run(); err != nil {
		slog.Error("corvus-control stopped", "err", err)
		os.Exit(1)
	}
}

// secretMinLen: generated secrets are 43 characters (32 random bytes, base64); shorter
// content is damaged (for example a file truncated by a crash).
const secretMinLen = 32

// secret returns a persistent random secret stored at path, created when the file does
// not exist. A file that exists but is damaged (empty, too short) is handled per secret:
//   - replaceable: a new secret is generated in its place. Safe for secrets that only
//     protect short-lived state or are handed to their users at every start: the
//     access-queue HMAC (visitors in a queue get new tickets), the debug key and the
//     Redis password (the ACL file is rewritten at every start).
//   - not replaceable (secrets/data_key): startup fails with an error, since a new key
//     would make every sealed setting unreadable.
func secret(path string, replaceable bool) (string, error) {
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if v := strings.TrimSpace(string(b)); len(v) >= secretMinLen {
			return v, nil
		}
		if !replaceable {
			return "", fmt.Errorf("%s is damaged (empty or too short): restore it from a backup; "+
				"deleting it starts with a new key, and settings sealed with the old one "+
				"(DNS credentials, two-factor secrets, alert and SSO secrets) must be entered again", path)
		}
		slog.Warn("secret file damaged, generating a new one", "file", path)
	case errors.Is(err, fs.ErrNotExist):
	default:
		return "", err
	}
	v := auth.RandomToken(32)
	if err := writeFileAtomic(path, []byte(v+"\n"), 0o600); err != nil {
		return "", err
	}
	return v, nil
}

// writeFileAtomic replaces path with data so that a crash leaves either the old or the
// new content: temporary file, fsync, rename, fsync of the directory.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // after a successful rename there is nothing left to remove
	if err := f.Chmod(mode); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync() // persist the rename (not supported everywhere)
		d.Close()
	}
	return nil
}

// applyStagedRestore applies a restore confirmed in the console, before anything opens
// the data. When it fails the previous state stays in place and startup continues with
// it. An interrupted restore that could not be rolled back is the exception: the data
// directory may lack the database or the data key, and starting would create an empty
// database and a new key, so startup stops with the error.
func applyStagedRestore(dataDir string, now time.Time) (restored bool, err error) {
	rb, err := backup.ApplyPending(dataDir, slog.Default(), now)
	var ie *backup.InterruptedRestoreError
	switch {
	case errors.As(err, &ie):
		return false, fmt.Errorf("refusing to start: %w; restore-journal.json in the restore-backup-* directory "+
			"lists the moves to undo by hand (or restore the data directory from a copy), then start again", err)
	case err != nil:
		slog.Error("staged restore was not applied", "err", err)
	case rb != "":
		slog.Warn("configuration restored from backup; the replaced files are kept for a manual rollback", "dir", rb)
	}
	return rb != "", nil
}

func adminCertPaths(cert, key, defaultDir string, tlsOn bool) (string, string, error) {
	cert = strings.TrimSpace(cert)
	key = strings.TrimSpace(key)

	if !tlsOn {
		if cert != "" {
			slog.Warn("CORVUS_ADMIN_CERT is ignored because CORVUS_ADMIN_TLS is disabled")
		}
		if key != "" {
			slog.Warn("CORVUS_ADMIN_KEY is ignored because CORVUS_ADMIN_TLS is disabled")
		}
		return "", "", nil
	}

	if cert == "" && key != "" {
		return "", "", fmt.Errorf("CORVUS_ADMIN_KEY is set but CORVUS_ADMIN_CERT is not: set both or neither")
	}
	if cert != "" && key == "" {
		return "", "", fmt.Errorf("CORVUS_ADMIN_CERT is set but CORVUS_ADMIN_KEY is not: set both or neither")
	}

	if cert == "" {
		return filepath.Join(defaultDir, "fullchain.pem"),
			filepath.Join(defaultDir, "privkey.pem"), nil
	}

	return cert, key, nil
}

func run() error {
	// before any process is started here: they must not inherit the supervisor's variables
	supStatusKey, supConsoleKey, gwStderr, gwLog, supervised := supervisedGateway()
	dataDir := env("CORVUS_DATA_DIR", "/data")
	withGateway := envBool("CORVUS_GATEWAY", true)
	tlsOn := envBool("CORVUS_ADMIN_TLS", true)

	adminCert, adminKey, err := adminCertPaths(
		os.Getenv("CORVUS_ADMIN_CERT"),
		os.Getenv("CORVUS_ADMIN_KEY"),
		filepath.Join(dataDir, "certs", "default"),
		tlsOn,
	)
	if err != nil {
		return err
	}
	validate.SetDataDir(dataDir)
	configRestored, err := applyStagedRestore(dataDir, time.Now())
	if err != nil {
		return err
	}
	// The image runs as the unprivileged "corvus" user (H9); nginx master and workers
	// share it. certs/ and secrets/ stay owner-only.
	for d, mode := range map[string]os.FileMode{"nginx": 0o755, "run": 0o755, "certs": 0o750, "secrets": 0o700} {
		p := filepath.Join(dataDir, d)
		if err := os.MkdirAll(p, mode); err != nil {
			return err
		}
		_ = os.Chmod(p, mode)
	}

	wrSecret, err := secret(filepath.Join(dataDir, "secrets", "waitroom_hmac"), true)
	if err != nil {
		return err
	}
	debugKey := ""
	if envBool("CORVUS_DEBUG_ENDPOINTS", false) {
		if debugKey, err = secret(filepath.Join(dataDir, "secrets", "debug_key"), true); err != nil {
			return err
		}
		slog.Warn("access queue debug endpoints (stats/reset) are ENABLED; key in secrets/debug_key")
	}

	paths := compiler.Paths{
		DataDir:     filepath.ToSlash(dataDir),
		LuaDir:      env("CORVUS_LUA_DIR", "/opt/corvus/lua"),
		HTMLDir:     env("CORVUS_HTML_DIR", "/opt/corvus/html"),
		MimeTypes:   env("CORVUS_MIME_TYPES", "/usr/local/openresty/nginx/conf/mime.types"),
		Resolver:    resolverSetting(env("CORVUS_RESOLVER", ""), defaultResolver("/etc/resolv.conf")),
		HTTPPort:    80,
		HTTPSPort:   443,
		StatusPort:  9180,
		ACMEPort:    9181,
		DefaultCert: filepath.ToSlash(filepath.Join(dataDir, "certs", "default")),
		// Public CAs for verified HTTPS backends (a host's own CA bundle replaces them).
		CABundle: env("CORVUS_CA_BUNDLE", compiler.DefaultCABundle),
	}
	if strings.TrimSpace(os.Getenv("CORVUS_ADMIN_CERT")) == "" {
		// the console serves the self-signed default certificate: hosts that forward to
		// the console over HTTPS verify against exactly that certificate
		paths.ConsoleCert = paths.DefaultCert + "/fullchain.pem"
	}
	// behaviour scenario counters (lua_shared_dict corvus_scn): a wrong size is reported
	// and the default used, so the gateway still starts
	if paths.ScenarioDictMB, err = compiler.ScenarioDictSize(os.Getenv("CORVUS_SCENARIO_DICT_MB")); err != nil {
		slog.Error("behaviour scenario memory", "err", err)
	}
	// Access-queue store. Without CORVUS_REDIS_HOST the image runs its own Redis-compatible
	// server (Valkey) on loopback, so a single container is a complete install; set
	// CORVUS_REDIS_HOST to use an external Redis instead (shared by several gateways).
	redisHost, redisPort := env("CORVUS_REDIS_HOST", ""), env("CORVUS_REDIS_PORT", "6379")
	embeddedRedis := redisHost == "" && withGateway
	// Ports Corvus listens on itself may not be taken by streams (TCP/UDP forwarding).
	adminListen, adminPort, err := adminListenAddr(env("CORVUS_ADMIN_LISTEN", ":9443"))
	if err != nil {
		return err
	}
	paths.AdminPort = adminPort
	if embeddedRedis {
		paths.RedisPort, _ = strconv.Atoi(redisPort)
	}
	// The health listener may not take one of those ports; its own port is then reserved
	// like them (the PROXY protocol ports are checked against it when they are saved).
	healthAddr, healthPort := healthListen(os.Getenv("CORVUS_HEALTH_LISTEN"), paths.ReservedPorts())
	paths.HealthPort = healthPort
	paths.IPv6, paths.ResolverIPv6 = ipv6Settings(env("CORVUS_IPV6", "auto"), ipv6Available)
	slog.Info("gateway IPv6", "listen", paths.IPv6, "resolver_aaaa", paths.ResolverIPv6)
	paths.HTTP3 = http3Allowed(os.Getenv("CORVUS_HTTP3"))
	paths.HTTP3Port = http3Port(os.Getenv("CORVUS_HTTP3_PORT"), paths.HTTPSPort)
	paths.HTTP3ReloadDrain = http3ReloadDrain(os.Getenv("CORVUS_HTTP3_RELOAD_DRAIN"))
	paths.Compression = compressionSetting(os.Getenv("CORVUS_COMPRESSION"))
	slog.Info("gateway HTTP/3 and compression", "http3_allowed", paths.HTTP3, "http3_port", paths.HTTP3Port,
		"http3_reload_drain_s", paths.HTTP3Drain(),
		"compression", strings.Join(paths.Compression, " "))
	hosts := adminHosts(env("CORVUS_ADMIN_HOSTS", ""), slog.Default())
	if err := certs.EnsureSelfSigned(paths.DefaultCert, "corvus-default", hosts); err != nil {
		return fmt.Errorf("default certificate: %w", err)
	}

	// CORVUS_DB_URL=postgres://... selects PostgreSQL (multi-node / HA); default is SQLite in the data volume.
	dbURL, err := secretEnv("CORVUS_DB_URL", filepath.Join(dataDir, "corvus.db"))
	if err != nil {
		return err
	}
	st, err := store.Open(dbURL)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer st.Close()
	slog.Info("configuration database", "engine", st.Dialect())
	// Optional health listener: up before the long part of the startup, so /healthz
	// answers and /readyz says "starting" meanwhile. A bind failure is logged only.
	ready := &health.Handler{Active: st.ActiveVersion}
	if healthAddr != "" {
		healthSrv := ready.Server(healthAddr)
		defer healthSrv.Close() // last: /readyz says "stopping" during the shutdown
		go func() {
			slog.Info("health checks listening", "addr", healthAddr)
			if err := healthSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error("health listener not started", "addr", healthAddr, "err", err)
			}
		}()
	}

	redisScript := env("CORVUS_REDIS_SCRIPT", "/opt/corvus/redis/waitroom.lua")
	if redisHost == "" {
		redisHost = "127.0.0.1"
	}
	// Redis authentication (H12). The bundled Redis loads an ACL file that we generate
	// (embedded: in the data directory; separate container: a shared volume); an
	// external Redis takes CORVUS_REDIS_USER/PASSWORD.
	redisUser := env("CORVUS_REDIS_USER", "corvus")
	redisPass, err := secretEnv("CORVUS_REDIS_PASSWORD", "")
	if err != nil {
		return err
	}
	if redisPass == "" {
		if redisPass, err = secret(filepath.Join(dataDir, "secrets", "redis_password"), true); err != nil {
			return err
		}
	}
	aclPath := env("CORVUS_REDIS_ACL_FILE", "")
	if embeddedRedis && aclPath == "" {
		aclPath = filepath.Join(dataDir, "run", "redis", "users.acl")
	}
	if aclPath != "" {
		if err := live.WriteACL(aclPath, redisUser, redisPass); err != nil {
			return fmt.Errorf("write redis ACL file: %w", err)
		}
	}

	dataKeyB64, err := secret(filepath.Join(dataDir, "secrets", "data_key"), false)
	if err != nil {
		return err
	}
	dataKey, err := base64.RawURLEncoding.DecodeString(dataKeyB64)
	if err != nil || len(dataKey) != 32 {
		return fmt.Errorf("secrets/data_key is not a valid key (32 bytes, base64): restore it from a backup")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	tc := traffic.New()
	tc.MaskIPs = func() bool { n, _ := st.Network(context.Background()); return n.MaskIPs }
	// Hosts and paths left out of the scanner count, in place before the collector reads
	// any request (the automatic bans service keeps them up to date afterwards).
	autoban.InstallScanExclude(ctx, st, tc)

	// Traffic history: statistics/events survive restarts; request logs are archived
	// per day (compressed) with retention by age and total size. Restored before the
	// gateway starts, so live events come after the restored ones.
	stopHistory := func() {}
	hist := &history.Service{Dir: filepath.Join(dataDir, "history"), Store: st, Collector: tc, ConfigRestored: configRestored}
	if err := hist.Open(ctx); err != nil {
		slog.Warn("traffic history disabled", "err", err)
		hist = nil
	} else {
		hist.Restore(ctx, time.Now())
		tc.Sink = hist.Sink
		// own context, so shutdown can wait for the final save (see stopHistory below)
		histCtx, histStop := context.WithCancel(context.Background())
		histDone := make(chan struct{})
		go func() { hist.Run(histCtx); close(histDone) }()
		stopHistory = func() {
			histStop()
			select {
			case <-histDone:
			case <-time.After(15 * time.Second):
				slog.Warn("traffic history: final save timed out")
			}
		}
	}
	// Access-log collector must listen before the gateway starts writing to it, and only
	// once it is set up (Sink): Listen starts reading at once.
	if err := tc.Listen(filepath.Join(dataDir, "run", "corvus-access.sock"), ctx.Done()); err != nil {
		slog.Warn("traffic collector disabled", "err", err)
	}

	// Managed rule bundle: body signatures + virtual-patch templates (signed updates).
	rulesSvc := &sigs.Service{Dir: filepath.Join(dataDir, "rules"), Store: st}
	if err := rulesSvc.Init(); err != nil {
		return err
	}

	// Read once here so an unknown value is logged once, not on every compile.
	loopback := loopbackMode()
	comp := &compiler.Compiler{P: paths, Lists: &ipset.Dir{Path: paths.ListDir()}, Bundle: rulesSvc.Bundle, Cloudflare: func(ctx context.Context, s *store.Store) []string {
		cf := netcfg.Cloudflare(ctx, s)
		return append(append([]string{}, cf.IPv4...), cf.IPv6...)
	}, Hosts: func() map[string]string { return compiler.StaticHosts(env("CORVUS_HOSTS_FILE", "/etc/hosts")) },
		// 127.0.0.1/localhost forward hosts mean the Docker host (as with NPM in host mode);
		// CORVUS_LOOPBACK=container keeps them pointing at the container itself.
		HostGateway: func() string {
			if loopback == "container" {
				return ""
			}
			return compiler.HostGateway(env("CORVUS_HOSTS_FILE", "/etc/hosts"), "/proc/net/dev", "/proc/net/route")
		}}
	// The gateway resolves forward host names and maps loopback targets; with the
	// gateway disabled neither applies, so log the network line only when it runs.
	if withGateway {
		// HostGateway is a closure so edits to the hosts file or a docker network
		// connect are picked up on each compile; call it once here for the log.
		slog.Info("gateway network", networkLogFields(paths.Resolver,
			loopback, comp.HostGateway(),
			embeddedRedis, net.JoinHostPort(redisHost, redisPort))...)
	}

	var runner gateway.Runner = gateway.Noop{}
	var or *gateway.OpenResty
	// Per-start key with which the gateway marks requests it proxies to the console;
	// the console trusts X-Forwarded-For from local peers only with it (api.ConsoleProxies).
	consoleKey := ""
	// Per-start key the gateway requires on its internal status endpoints (/bans,
	// /bad-behaviour, /under-attack), so they are not reachable through a proxied target.
	statusKey := ""
	if withGateway {
		consoleKey = auth.RandomToken(32)
		statusKey = auth.RandomToken(32)
		if supervised {
			// the supervisor's keys: a gateway adopted after a restart still has them
			consoleKey, statusKey = supConsoleKey, supStatusKey
		}
	}
	dep := &deploy.Deployer{Store: st, Compiler: comp, Dir: filepath.Join(dataDir, "nginx"), Keep: 20}
	if withGateway {
		or = &gateway.OpenResty{
			Bin:         env("CORVUS_OPENRESTY_BIN", "/usr/local/openresty/bin/openresty"),
			CurrentConf: dep.CurrentConf(),
			StatusURL:   "http://127.0.0.1:9180/version",
			Env: []string{
				"CORVUS_WR_SECRET=" + wrSecret, "CORVUS_DEBUG_KEY=" + debugKey, "CORVUS_CONSOLE_KEY=" + consoleKey,
				"CORVUS_STATUS_KEY=" + statusKey,
				"CORVUS_REDIS_HOST=" + redisHost, "CORVUS_REDIS_PORT=" + redisPort, "CORVUS_REDIS_SCRIPT=" + redisScript,
				"CORVUS_REDIS_USER=" + redisUser, "CORVUS_REDIS_PASSWORD=" + redisPass,
			},
		}
		if supervised {
			or.Stderr = gwStderr
			or.FeedLog(gwLog)
			// the gateway kept running while corvus-control restarted (crash): take it over
			if pid := gateway.FindAdoptable("/proc", filepath.Join(dataDir, "run", "nginx.pid"), or.Bin, os.Getppid()); pid > 0 {
				if err := or.Adopt(pid); err != nil {
					slog.Warn("running gateway not adopted", "pid", pid, "err", err)
				}
			}
		}
		runner = or
	}
	dep.Runner = runner

	// One-time: NPM-style access-list IP rules → security rules (access lists keep Basic auth).
	if n, err := st.MigrateAccessListIPRules(ctx); err != nil {
		return fmt.Errorf("migrate access list IP rules: %w", err)
	} else if n > 0 {
		slog.Info("access list IP rules converted to security rules", "rules", n)
	}

	// Automatic IP bans (fail2ban-style) pushed to the gateway's shared memory, and the
	// ban list of TCP/UDP streams as a range file (run/bans/current). That file is written
	// before the gateway starts: its stream workers map it when they load the configuration.
	ban := &autoban.Service{Store: st, Traffic: tc}
	// Behaviour scenarios (ADR-007): their settings ride along with the ban list, their
	// bans are recorded with the bad-behaviour ones, and their counters are polled.
	scenarioStats := &scenario.Poller{Store: st}
	ban.Scenarios = scenario.Hooks{Store: st, Stats: scenarioStats}
	if withGateway {
		ban.PushURL = "http://127.0.0.1:9180/bans"
		ban.HitsURL = "http://127.0.0.1:9180/bad-behaviour"
		ban.StatusKey = statusKey
		ban.SeedFile = filepath.Join(dataDir, "run", "bans-seed.json")
		ban.SnapshotDir = filepath.Join(dataDir, "run", "bans")
		if err := ban.WriteSnapshot(ctx, time.Now()); err != nil {
			slog.Error("stream ban list not written at startup; streams refuse no banned client until it is", "err", err)
		}
	}

	// Degraded mode: whatever goes wrong with the gateway, the control plane and
	// its console keep running so the operator can fix it.
	if err := dep.EnsureCurrent(ctx); err != nil {
		slog.Error("DEGRADED: the configuration could not be deployed at startup; falling back to an earlier one", "err", err)
		if _, ferr := dep.Fallback(ctx, "", "startup deployment failed"); ferr != nil {
			slog.Error("DEGRADED: no usable gateway configuration; the gateway will not start until the settings are fixed in the console", "err", ferr)
		}
	}
	var rd *gateway.Redis
	if embeddedRedis {
		rd = &gateway.Redis{Bin: env("CORVUS_REDIS_BIN", "/usr/bin/valkey-server"), Port: redisPort, ACLFile: aclPath,
			Dir: filepath.Join(dataDir, "run", "redis"), MaxMemory: env("CORVUS_REDIS_MAXMEMORY", "256mb"),
			LuaModule: env("CORVUS_REDIS_LUA_MODULE", "/usr/lib/valkey/modules/lua.so")}
		startRedis(ctx, rd)
	}
	if or != nil {
		go or.Supervise(ctx, gatewayBootFailure(ctx, dep))
	}
	// readiness checks start now; the fields are set before SetStarted, which is what
	// makes the handler read them
	if or != nil {
		ready.Gateway = func() bool { running, _ := or.Status(); return running }
		ready.ProbeURL = "http://127.0.0.1:9180/healthz"
	}
	ready.SetStarted()

	lv, err := live.New(net.JoinHostPort(redisHost, redisPort), redisUser, redisPass, redisScript)
	if err != nil {
		slog.Warn("live access queue stats disabled", "err", err)
	} else {
		// the access queue is one Lua script run by the store: say so loudly when the
		// store cannot run scripts (the gateway keeps serving; queues do not queue)
		go watchRedisScripting(ctx, lv, embeddedRedis, redisScriptingInterval)
	}

	setup := auth.NewSetupToken()
	preset, err := secretEnv("CORVUS_SETUP_TOKEN", "") // trimmed: a stray newline (CRLF env file) could never be typed
	if err != nil {
		return err
	}
	if preset != "" {
		if setup, err = auth.PresetSetupToken(preset); err != nil {
			return fmt.Errorf("CORVUS_SETUP_TOKEN: %w", err)
		}
	}
	if n, _ := st.CountUsers(ctx); n == 0 {
		if preset != "" {
			slog.Warn("no administrator yet — open the admin UI and enter the setup token from CORVUS_SETUP_TOKEN")
		} else {
			slog.Warn("no administrator yet — open the admin UI and enter this setup token", "setup_token", setup.Value())
		}
	}

	// DNS provider keys entered as text (TransIP) exist here only while an order starts
	acmeKeyDir := filepath.Join(dataDir, "run", "acme-keys")
	if err := acme.PrepareKeyDir(acmeKeyDir, true); err != nil {
		return err
	}
	// CORVUS_ACME_RESOLVER: DNS servers lego asks during DNS-01 (zone and nameserver lookup,
	// propagation). Set once here because lego keeps the list process-wide; empty keeps the
	// servers of /etc/resolv.conf.
	if servers := acmeNameservers(env("CORVUS_ACME_RESOLVER", "")); len(servers) > 0 {
		if err := acme.SetResolvers(servers); err != nil {
			return fmt.Errorf("CORVUS_ACME_RESOLVER: %w", err)
		}
		slog.Info("ACME DNS-01 resolver", "servers", strings.Join(servers, " "))
	}
	acmeSvc := &acme.Service{Store: st, Key: dataKey, CertDir: paths.CertDir, Directory: env("CORVUS_ACME_DIRECTORY", ""),
		DirectorySuffix: env("CORVUS_ACME_DIRECTORY_SUFFIX", ""), KeyDir: acmeKeyDir,
		OnIssued: func(ctx context.Context) {
			if err := dep.Refresh(ctx, "certificate issued/renewed"); err != nil {
				slog.Error("redeploy after certificate issuance failed", "err", err)
			}
		}}
	acmeSrv := &http.Server{Addr: fmt.Sprintf("127.0.0.1:%d", paths.ACMEPort), Handler: acmeSvc.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := acmeSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("ACME challenge server", "err", err)
		}
	}()
	// Per-certificate DNS secrets of older versions become saved DNS credentials.
	if _, err := acmeSvc.AdoptLegacyCredentials(ctx); err != nil {
		slog.Warn("moving per-certificate DNS credentials failed; they keep working as they are", "err", err)
	}
	go acmeSvc.RenewLoop(ctx)

	// Country database for security rules (DB-IP Lite, monthly). CORVUS_GEOIP=off disables
	// downloads; CORVUS_GEOIP_URL points at a mirror (air-gapped installs).
	geo := &geoip.Service{Dir: filepath.Join(dataDir, "geoip"), URL: env("CORVUS_GEOIP_URL", ""),
		Disabled: geoipDisabled(),
		OnUpdated: func(ctx context.Context) {
			if err := dep.Refresh(ctx, "country database updated"); err != nil {
				slog.Error("redeploy after country database update failed", "err", err)
			}
		}}
	go geo.Run(ctx)

	rulesSvc.OnUpdated = func(ctx context.Context) {
		if err := dep.Refresh(ctx, "rule bundle updated"); err != nil {
			slog.Error("redeploy after rule bundle update failed", "err", err)
		}
	}
	go rulesSvc.Run(ctx)

	// "Under attack" mode, automatic activations pushed to the gateway's shared memory.
	ua := &underattack.Service{Store: st, Traffic: tc}
	// Login page session versions pushed to the gateway's shared memory (#294).
	sessions := &signin.Sessions{Store: st}
	if withGateway {
		ua.PushURL = "http://127.0.0.1:9180/under-attack"
		ua.StatusKey = statusKey
		sessions.PushURL = "http://127.0.0.1:9180/signin-sessions"
		sessions.StatusKey = statusKey
		// empty shared memory: push the activations and the session versions at once
		ban.OnGatewayRestart = func() {
			ua.Trigger()
			sessions.Trigger()
		}
	}
	go ban.Run(ctx)
	if withGateway {
		// access log records the gateway could not deliver (console, /metrics, alert)
		go tc.PollLogDrops(ctx, "http://127.0.0.1:9180/log-drops", statusKey, traffic.LogDropsPollInterval)
		// behaviour scenario counters and samples (console, /metrics, alert)
		scenarioStats.URL, scenarioStats.StatusKey = "http://127.0.0.1:9180/scenarios", statusKey
		go scenarioStats.Run(ctx, scenario.PollInterval)
		// connections refused on TCP/UDP streams and the state of their ban list
		go tc.PollStreamBans(ctx, filepath.Join(dataDir, "run", "stream-bans-status.json"), traffic.StreamBansPollInterval)
	}
	go ua.Run(ctx)
	go sessions.Run(ctx)

	// Login pages in front of proxy hosts (#294): the gateway asks here whether a sign-in
	// is valid; it never sees password hashes or TOTP secrets.
	// Failed attempts count per client, per user name (or known browser) and per login
	// page; a page whose budget is spent locks out unknown browsers with back-off.
	signinSvc := &signin.Service{Store: st, DataKey: dataKey,
		IP: auth.NewLimiter(10, 10*time.Minute), Account: auth.NewLimiter(10, 15*time.Minute),
		Host: signin.NewBudget(30, 10*time.Minute), Revoked: sessions.Trigger}
	if err := signinSvc.Serve(ctx, filepath.Join(dataDir, "run", "corvus-signin.sock")); err != nil {
		return fmt.Errorf("sign-in socket: %w", err)
	}

	// Lists fed from a URL (e.g. Tor exit nodes, bad-bot User-Agents).
	listFeeds := &feeds.Service{Store: st, Lists: comp.Lists, Apply: func(ctx context.Context, msg string, mutate func(tx *store.Store) error) error {
		if dep.RollbackActive(ctx) {
			// keep the operator's rollback: store the new list, deploy it later
			slog.Warn("rollback active: list stored, not deployed", "reason", msg)
			return st.WithTx(ctx, mutate)
		}
		_, err := dep.Apply(ctx, nil, msg, mutate)
		return err
	}}
	// Test only (deploy/dev integration checks): feeds from a private fixture server.
	if hosts := env("CORVUS_TEST_FEED_HOSTS", ""); hosts != "" {
		var ca []byte
		if p := env("CORVUS_TEST_FEED_CA", ""); p != "" {
			if ca, err = os.ReadFile(p); err != nil {
				return fmt.Errorf("CORVUS_TEST_FEED_CA: %w", err)
			}
		}
		if listFeeds.Client, err = feeds.TestClient(strings.Split(hosts, ","), ca); err != nil {
			return fmt.Errorf("CORVUS_TEST_FEED_CA: %w", err)
		}
		slog.Warn("TEST ONLY: list feeds may use these private hosts", "hosts", hosts)
	}
	go listFeeds.Run(ctx)

	// New release notice in the console (GitHub "latest release", twice a day).
	var updates *update.Checker
	if envBool("CORVUS_UPDATE_CHECK", true) {
		updates = &update.Checker{Current: version}
		go updates.Run(ctx)
	}

	adminProxies, err := netcfg.NormalizeTrustedCIDRs(strings.Split(env("CORVUS_ADMIN_TRUSTED_PROXIES", ""), ","))
	if err != nil {
		return fmt.Errorf("CORVUS_ADMIN_TRUSTED_PROXIES: %w", err)
	}
	srv := &api.Server{Store: st, Deployer: dep, Paths: paths, Live: lv, Setup: setup,
		Limiter: auth.NewLimiter(10, 10*time.Minute), UI: webui.Handler(), SecureCookie: tlsOn, Version: version, Updates: updates, Proxies: api.NewConsoleProxies(adminProxies, consoleKey),
		AcctLimiter: auth.NewLimiter(10, 15*time.Minute),
		Traffic:     tc, ACME: acmeSvc, NPMImportDir: env("CORVUS_IMPORT_DIR", "/import"), DataKey: dataKey, MFA: auth.NewMFAChallenges(), GeoIP: geo, AutoBan: ban, Scenarios: scenarioStats, UnderAttack: ua, SigninSessions: sessions, History: hist, Rules: rulesSvc, Feeds: listFeeds}
	if or != nil {
		srv.Gateway = or.Status
		srv.GatewayProblem = or.Problem
		srv.UpstreamFailures = or.UpstreamFailures
	}
	srv.Alerts = &alerts.Engine{Store: st, Key: dataKey, Src: alerts.Sources{
		Traffic:     tc,
		RedisUp:     lv.Ping,
		RedisScript: lv.ScriptError,
		UnderAttack: ua.Drain,
		Signin:      signinSvc,
		Scenarios:   scenarioStats,
		Rooms: func(ctx context.Context) []live.Stats {
			rooms, err := st.ListWaitrooms(ctx)
			if err != nil {
				return nil
			}
			out := make([]live.Stats, 0, len(rooms))
			for _, r := range rooms {
				if r.Enabled {
					out = append(out, lv.Room(ctx, r))
				}
			}
			return out
		},
	}}
	if lv == nil {
		srv.Alerts.Src.RedisUp = nil // no Redis client: never report Redis as down
		srv.Alerts.Src.RedisScript = nil
	}
	go srv.Alerts.Run(ctx)
	go srv.PurgeLoop(ctx)
	go srv.ExceptionExpiryLoop(ctx)

	hs := &http.Server{
		Addr:              adminListen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// A save ends in a deploy: openresty -t (up to 30 s) and the reload check (up to
		// 15 s) on slow devices, plus rendering. Long downloads and refreshes extend
		// their own deadline.
		WriteTimeout: 150 * time.Second,
		IdleTimeout:  120 * time.Second,
		TLSConfig:    &tls.Config{MinVersion: tls.VersionTLS12},
	}
	errc := make(chan error, 1)
	go func() {
		slog.Info("admin UI/API listening", "addr", hs.Addr, "tls", tlsOn, "version", version)
		var err error
		if tlsOn {
			err = hs.ListenAndServeTLS(adminCert, adminKey)
		} else {
			err = hs.ListenAndServe()
		}
		if !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
		slog.Info("shutting down")
	case err := <-errc:
		runErr = fmt.Errorf("admin server: %w", err)
	}
	// first, so load balancers and keepalived move traffic away during the graceful stop
	ready.SetStopping()
	// Save traffic history first: the container runtime kills the process 10 s after the
	// stop signal (Docker's default), and both a slow console request (admin server
	// shutdown) and open WebSockets (graceful nginx stop) can take that long.
	stopHistory()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = hs.Shutdown(shutdownCtx)
	_ = acmeSrv.Shutdown(shutdownCtx)
	if or != nil {
		or.Stop(10 * time.Second)
	}
	if rd != nil {
		rd.Stop(5 * time.Second)
	}
	return runErr
}
