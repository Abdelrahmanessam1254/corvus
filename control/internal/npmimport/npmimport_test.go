package npmimport

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"corvus/control/internal/validate"

	_ "modernc.org/sqlite"
)

// Schema subset of NPM v2.16.
const npmSchema = `
CREATE TABLE user (id INTEGER PRIMARY KEY, email TEXT, is_deleted INTEGER DEFAULT 0);
CREATE TABLE certificate (id INTEGER PRIMARY KEY, owner_user_id INTEGER, provider TEXT, nice_name TEXT, domain_names TEXT, meta TEXT, is_deleted INTEGER DEFAULT 0);
CREATE TABLE access_list (id INTEGER PRIMARY KEY, name TEXT, satisfy_any INTEGER, pass_auth INTEGER DEFAULT 1, is_deleted INTEGER DEFAULT 0);
CREATE TABLE access_list_client (id INTEGER PRIMARY KEY, access_list_id INTEGER, address TEXT, directive TEXT);
CREATE TABLE access_list_auth (id INTEGER PRIMARY KEY, access_list_id INTEGER, username TEXT, password TEXT);
CREATE TABLE proxy_host (id INTEGER PRIMARY KEY, domain_names TEXT, forward_scheme TEXT, forward_host TEXT, forward_port INTEGER,
  access_list_id INTEGER DEFAULT 0, certificate_id INTEGER DEFAULT 0, ssl_forced INTEGER, block_exploits INTEGER, allow_websocket_upgrade INTEGER,
  http2_support INTEGER, enabled INTEGER, advanced_config TEXT, locations TEXT, is_deleted INTEGER DEFAULT 0);
CREATE TABLE stream (id INTEGER PRIMARY KEY, incoming_port INTEGER, forwarding_host TEXT, forwarding_port INTEGER, tcp_forwarding INTEGER,
  udp_forwarding INTEGER, certificate_id INTEGER DEFAULT 0, enabled INTEGER, meta TEXT, is_deleted INTEGER DEFAULT 0);
CREATE TABLE redirection_host (id INTEGER PRIMARY KEY, domain_names TEXT, forward_scheme TEXT DEFAULT 'auto', forward_domain_name TEXT,
  forward_http_code INTEGER DEFAULT 302, preserve_path INTEGER, certificate_id INTEGER DEFAULT 0, ssl_forced INTEGER, http2_support INTEGER,
  block_exploits INTEGER, enabled INTEGER, advanced_config TEXT, is_deleted INTEGER DEFAULT 0);
INSERT INTO redirection_host VALUES (1, '["old.example.com","www.old.example.com"]', 'https', 'new.example.com', 301, 1, 2, 1, 1, 1, 1, '', 0);
INSERT INTO redirection_host VALUES (2, '["legacy.example.com"]', '$scheme', 'https://example.com/landing', 300, 0, 0, 0, 0, 0, 0, 'return 410 $server;', 0);
INSERT INTO redirection_host VALUES (3, '["deleted-redirect.example.com"]', 'http', 'example.com', 302, 0, 0, 0, 0, 0, 1, '', 1);
INSERT INTO user VALUES (1, 'ops@example.com', 0);
INSERT INTO certificate VALUES (1, 1, 'letsencrypt', 'shop', '["shop.example.com"]', '{"dns_challenge":true,"dns_provider":"cloudflare","dns_provider_credentials":"# Cloudflare API token\ndns_cloudflare_api_token = cf-token-123"}', 0);
INSERT INTO certificate VALUES (2, 1, 'other', 'custom', '["a.example.com"]', '{}', 0);
INSERT INTO certificate VALUES (3, 1, 'other', 'gone', '["old.example.com"]', '{}', 1);
INSERT INTO access_list VALUES (1, 'office', 1, 1, 0);
INSERT INTO access_list_client VALUES (1, 1, '192.168.0.0/24', 'allow');
INSERT INTO access_list_auth VALUES (1, 1, 'alice', 'plain-secret');
INSERT INTO proxy_host VALUES (1, '["shop.example.com"]', 'http', 'app', 8080, 1, 1, 1, 1, 1, 1, 1, 'client_max_body_size 20m;', '[]', 0);
INSERT INTO proxy_host VALUES (2, '["b.example.com"]', 'http', 'b', 80, 0, 0, 0, 0, 0, 0, 1, 'proxy_pass $forward_scheme://$server:$port;',
  '[{"path":"/x"},{"path":"/api","forward_scheme":"https","forward_host":"api/v2/","forward_port":8443,"advanced_config":"proxy_read_timeout 5s;"},{"path":"/s","forward_scheme":"http","forward_host":"s","forward_port":"81","advanced_config":"proxy_pass $forward_scheme://$server;"}]', 0);
INSERT INTO proxy_host VALUES (3, '["deleted.example.com"]', 'http', 'c', 80, 0, 0, 0, 0, 0, 0, 1, '', '[]', 1);
INSERT INTO stream VALUES (1, 5432, ' db ', 5432, 1, 0, 2, 1, '{}', 0);
INSERT INTO stream VALUES (2, 53, '10.0.0.53', 53, 1, 1, 0, 0, '{}', 0);
INSERT INTO stream VALUES (3, 1194, 'vpn', 1194, 0, 1, 2, 1, '{}', 0);
INSERT INTO stream VALUES (4, 25, 'mail', 25, 1, 0, 0, 1, '{}', 1);
`

func TestRead(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	os.MkdirAll(filepath.Join(data, "custom_ssl", "npm-2"), 0o755)
	os.MkdirAll(filepath.Join(root, "letsencrypt", "live", "npm-1"), 0o755)
	for _, p := range []string{filepath.Join(data, "custom_ssl", "npm-2"), filepath.Join(root, "letsencrypt", "live", "npm-1")} {
		os.WriteFile(filepath.Join(p, "fullchain.pem"), []byte("CERT"), 0o644)
		os.WriteFile(filepath.Join(p, "privkey.pem"), []byte("KEY"), 0o600)
	}
	db, err := sql.Open("sqlite", filepath.Join(data, "database.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(npmSchema); err != nil {
		t.Fatal(err)
	}
	db.Close()

	snap, err := Read(context.Background(), Source{DataDir: data, LetsEncryptDir: filepath.Join(root, "letsencrypt")})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.ProxyHosts) != 2 || len(snap.Certificates) != 2 || len(snap.AccessLists) != 1 {
		t.Fatalf("soft-deleted rows not filtered: %d hosts %d certs %d acls", len(snap.ProxyHosts), len(snap.Certificates), len(snap.AccessLists))
	}
	h1, h2 := snap.ProxyHosts[0], snap.ProxyHosts[1]
	if !h1.SSLForced || !h1.Websocket || !h1.HTTP2 || h1.CertificateID != 1 || h1.AccessListID != 1 || h1.AdvancedConfig == "" {
		t.Fatalf("host 1 mapping: %+v", h1)
	}
	// host 2: NPM-specific config dropped; location /x (no upstream) skipped, /api imported
	// with the forward path from forward_host, /s imported without its NPM-specific snippet
	if h2.AdvancedConfig != "" || h2.Locations != 3 || len(h2.Warnings) != 3 || len(h2.CustomLocations) != 2 {
		t.Fatalf("host 2 should drop NPM-specific config and import valid locations: %+v", h2)
	}
	if l := h2.CustomLocations[0]; l.Path != "/api" || l.ForwardScheme != "https" || l.ForwardHost != "api" || l.ForwardPort != 8443 ||
		l.ForwardPath != "/v2/" || l.AdvancedConfig != "proxy_read_timeout 5s;" {
		t.Fatalf("location /api: %+v", l)
	}
	if l := h2.CustomLocations[1]; l.Path != "/s" || l.ForwardHost != "s" || l.ForwardPort != 81 || l.AdvancedConfig != "" {
		t.Fatalf("location /s: %+v", l)
	}
	if h1.CustomLocations == nil || len(h1.CustomLocations) != 0 {
		t.Fatalf("host 1 locations: %+v", h1.CustomLocations)
	}
	le := snap.Certificates[0]
	if le.DNSCredentials == nil || le.DNSCredentials.APIToken != "cf-token-123" || le.Email != "ops@example.com" || !le.FilesFound {
		t.Fatalf("LE cert: %+v", le)
	}
	a := snap.AccessLists[0]
	if a.SatisfyAll || len(a.Clients) != 1 || a.Users[0].Password != "plain-secret" {
		t.Fatalf("acl: %+v", a)
	}
	if len(snap.Warnings) != 0 || snap.UnknownHosts != nil {
		t.Fatalf("unexpected warnings / default site (no setting table): %v %+v", snap.Warnings, snap.UnknownHosts)
	}
	if len(snap.Streams) != 3 {
		t.Fatalf("streams (soft-deleted must be filtered): %+v", snap.Streams)
	}
	s1, s2, s3 := snap.Streams[0], snap.Streams[1], snap.Streams[2]
	if s1.NPMID != 1 || s1.IncomingPort != 5432 || s1.ForwardHost != "db" || s1.ForwardPort != 5432 || !s1.TCP || s1.UDP || s1.CertificateID != 2 || !s1.Enabled {
		t.Fatalf("stream 1 mapping: %+v", s1)
	}
	if !s2.TCP || !s2.UDP || s2.Enabled || s2.CertificateID != 0 || s2.ForwardHost != "10.0.0.53" {
		t.Fatalf("stream 2 mapping: %+v", s2)
	}
	// UDP only: the certificate cannot be used
	if s3.TCP || !s3.UDP || s3.CertificateID != 0 || len(s3.Warnings) != 1 {
		t.Fatalf("stream 3 mapping: %+v", s3)
	}
	if len(snap.Redirects) != 2 {
		t.Fatalf("redirection hosts: %+v", snap.Redirects)
	}
	r1, r2 := snap.Redirects[0], snap.Redirects[1]
	if r1.NPMID != 1 || len(r1.Domains) != 2 || r1.ForwardScheme != "https" || r1.ForwardDomain != "new.example.com" || r1.HTTPCode != 301 ||
		!r1.PreservePath || r1.CertificateID != 2 || !r1.SSLForced || !r1.HTTP2 || !r1.BlockExploits || !r1.Enabled || len(r1.Warnings) != 0 ||
		r1.Forward != "301 https://new.example.com$request_uri" {
		t.Fatalf("redirect 1 mapping: %+v", r1)
	}
	// "$scheme" (older NPM) is auto, a scheme typed into the target is kept, 300 becomes 302,
	// NPM-specific advanced config is dropped.
	if r2.ForwardScheme != "https" || r2.ForwardDomain != "example.com/landing" || r2.HTTPCode != 302 || r2.PreservePath || r2.Enabled ||
		r2.AdvancedConfig != "" || len(r2.Warnings) != 2 {
		t.Fatalf("redirect 2 mapping: %+v", r2)
	}
}

func TestReadLegacyRedirects(t *testing.T) {
	data := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(data, "database.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	// NPM before 2.8: no forward_scheme / forward_http_code columns.
	if _, err := db.Exec(`
CREATE TABLE proxy_host (id INTEGER PRIMARY KEY, domain_names TEXT, forward_scheme TEXT, forward_host TEXT, forward_port INTEGER,
  access_list_id INTEGER DEFAULT 0, certificate_id INTEGER DEFAULT 0, ssl_forced INTEGER, block_exploits INTEGER, allow_websocket_upgrade INTEGER,
  http2_support INTEGER, enabled INTEGER, advanced_config TEXT, locations TEXT, is_deleted INTEGER DEFAULT 0);
CREATE TABLE certificate (id INTEGER PRIMARY KEY, owner_user_id INTEGER, provider TEXT, nice_name TEXT, domain_names TEXT, meta TEXT, is_deleted INTEGER DEFAULT 0);
CREATE TABLE access_list (id INTEGER PRIMARY KEY, name TEXT, satisfy_any INTEGER, is_deleted INTEGER DEFAULT 0);
CREATE TABLE redirection_host (id INTEGER PRIMARY KEY, domain_names TEXT, forward_domain_name TEXT, preserve_path INTEGER, certificate_id INTEGER DEFAULT 0,
  ssl_forced INTEGER, http2_support INTEGER, block_exploits INTEGER, enabled INTEGER, advanced_config TEXT, is_deleted INTEGER DEFAULT 0);
INSERT INTO redirection_host VALUES (1, '["a.example.com"]', 'b.example.com', 1, 0, 0, 0, 1, 1, NULL, 0);
CREATE TABLE stream (id INTEGER PRIMARY KEY, incoming_port INTEGER, forward_ip TEXT, forwarding_port INTEGER, tcp_forwarding INTEGER,
  udp_forwarding INTEGER, enabled INTEGER, is_deleted INTEGER DEFAULT 0);
INSERT INTO stream VALUES (1, 2222, '10.0.0.2', 22, 1, 0, 1, 0);
`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	snap, err := Read(context.Background(), Source{DataDir: data})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Redirects) != 1 || snap.Redirects[0].ForwardScheme != "auto" || snap.Redirects[0].HTTPCode != 302 || snap.Redirects[0].ForwardDomain != "b.example.com" {
		t.Fatalf("legacy redirect: %+v", snap.Redirects)
	}
	// NPM before 2.9: forward_ip, no certificate_id.
	if len(snap.Streams) != 1 || snap.Streams[0].ForwardHost != "10.0.0.2" || snap.Streams[0].IncomingPort != 2222 || snap.Streams[0].ForwardPort != 22 || !snap.Streams[0].TCP {
		t.Fatalf("legacy stream: %+v", snap.Streams)
	}
}

func TestDefaultSite(t *testing.T) {
	for _, c := range []struct {
		value, meta string
		mode, url   string // "" mode = nothing to import
		warn        bool
	}{
		{"congratulations", `{}`, "not_found", "", false},
		{"404", `{"redirect":"","html":""}`, "not_found", "", false},
		{"444", `{}`, "close", "", false},
		{"redirect", `{"redirect":"https://www.example.com/"}`, "redirect", "https://www.example.com/", false},
		{"redirect", `{"redirect":"www.example.com"}`, "", "", true},
		{"html", `{"html":"<p>hi</p>"}`, "not_found", "", true},
		{"other", `{}`, "not_found", "", true},
	} {
		u, warn := DefaultSite(c.value, c.meta)
		switch {
		case c.mode == "" && u != nil, c.mode != "" && (u == nil || u.Mode != c.mode || u.RedirectURL != c.url):
			t.Errorf("%s %s: got %+v", c.value, c.meta, u)
		case (warn != "") != c.warn:
			t.Errorf("%s %s: warning %q", c.value, c.meta, warn)
		}
	}

	// Read offers only a setting other than the Corvus default.
	for _, c := range []struct {
		row  string
		mode string
		warn int
	}{
		{`('default-site', 'congratulations', '{}')`, "", 0},
		{`('default-site', '444', '{}')`, "close", 0},
		{`('default-site', 'redirect', '{"redirect":"https://example.com/hello"}')`, "redirect", 0},
		{`('default-site', 'html', '{"html":"<p>x</p>"}')`, "", 1},
	} {
		data := t.TempDir()
		db, err := sql.Open("sqlite", filepath.Join(data, "database.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(npmSchema + "CREATE TABLE setting (id TEXT PRIMARY KEY, name TEXT, description TEXT, value TEXT, meta TEXT);\n" +
			"INSERT INTO setting (id, value, meta) VALUES " + c.row + ";"); err != nil {
			t.Fatal(err)
		}
		db.Close()
		snap, err := Read(context.Background(), Source{DataDir: data, LetsEncryptDir: filepath.Join(data, "le")})
		if err != nil {
			t.Fatal(err)
		}
		if got := snap.UnknownHosts; (c.mode == "") != (got == nil) || (got != nil && got.Mode != c.mode) || len(snap.Warnings) != c.warn {
			t.Errorf("%s: unknown hosts %+v, warnings %v", c.row, got, snap.Warnings)
		}
	}
}

func TestReadExplainsMissingDatabase(t *testing.T) {
	dir := t.TempDir()
	_, err := Read(context.Background(), Source{DataDir: dir})
	if err == nil || !strings.Contains(err.Error(), "not found") || !strings.Contains(err.Error(), "MariaDB") {
		t.Fatalf("empty data dir: got %v", err)
	}
	_, err = Read(context.Background(), Source{DataDir: filepath.Join(dir, "missing")})
	if err == nil || !strings.Contains(err.Error(), "not accessible") {
		t.Fatalf("missing data dir: got %v", err)
	}
}

func TestKeptLimits(t *testing.T) {
	ptr := func(p *int) string {
		if p == nil {
			return "nil"
		}
		return strconv.Itoa(*p)
	}
	for _, c := range []struct {
		cfg             string
		ws              bool
		upload, timeout string
	}{
		{"client_max_body_size 64m; proxy_read_timeout 300s;", false, "64", "300"},
		{"client_max_body_size 0;", false, "0", "nil"},
		{"client_max_body_size 512k;", false, "1", "nil"},    // rounded up to whole MB
		{"client_max_body_size 1G;", false, "1024", "nil"},   // upper-case suffix
		{"client_max_body_size 1048577;", false, "2", "nil"}, // bytes
		{"client_max_body_size 1048576m;", false, "1048576", "nil"},
		{"client_max_body_size 1048577m;", false, "nil", "nil"}, // above Corvus's limit
		{"client_max_body_size 99999999999999999999g;", false, "nil", "nil"},
		{"client_max_body_size -0;", false, "nil", "nil"}, // nginx accepts digits only
		{"client_max_body_size +10m;", false, "nil", "nil"},
		{"client_max_body_size m;", false, "nil", "nil"},
		{"client_max_body_size 10x;", false, "nil", "nil"},
		// one timeout for both: the longer effective one, a missing one being nginx's 60 s
		{"proxy_read_timeout 120; proxy_send_timeout 1h30m;", false, "nil", "5400"},
		{"proxy_read_timeout '1h 30m';", false, "nil", "5400"}, // nginx allows spaces between parts
		{"proxy_send_timeout 15s;", false, "nil", "nil"},       // read stays nginx's 60 s: nothing longer to keep
		{"proxy_read_timeout 61500ms;", false, "nil", "62"},    // rounded up
		{"proxy_read_timeout 1d;", false, "nil", "86400"},
		{"proxy_read_timeout 86401s;", false, "nil", "nil"},                      // above Corvus's limit
		{"proxy_read_timeout 2d; proxy_send_timeout 300s;", false, "nil", "nil"}, // never keep a shorter one
		{"proxy_read_timeout 30s1m;", false, "nil", "nil"},                       // units must go from large to small
		{"proxy_read_timeout 1s1s;", false, "nil", "nil"},
		{"proxy_read_timeout 1m30;", false, "nil", "nil"},
		{"proxy_read_timeout off;", false, "nil", "nil"},
		{"proxy_read_timeout 300s;", true, "nil", "nil"},   // a WebSocket host has an hour already
		{"proxy_read_timeout 7200s;", true, "nil", "7200"}, // longer than that is kept
		{"location / { client_max_body_size 5m; proxy_read_timeout 900s; proxy_pass $forward_scheme://$server:$port; }", false, "5", "900"},
		{"client_max_body_size 1m; location / { client_max_body_size 0; }", false, "0", "nil"},    // location / wins
		{"location /s/ { client_max_body_size 5m; proxy_read_timeout 9s; }", false, "nil", "nil"}, // other locations: not the host's
		{"location = / { client_max_body_size 5m; }", false, "nil", "nil"},
		{"# client_max_body_size 5m;\ninclude /etc/nginx/x.conf;", false, "nil", "nil"}, // comment
		{"client_max_body_size 5m; location / {", false, "5", "nil"},                    // syntax error after it
	} {
		def := 60
		if c.ws {
			def = 3600
		}
		u, to := keptLimits(c.cfg, def, false)
		if ptr(u) != c.upload || ptr(to) != c.timeout {
			t.Errorf("%q (ws %v): upload %s timeout %s, want %s %s", c.cfg, c.ws, ptr(u), ptr(to), c.upload, c.timeout)
		}
	}
	// With other imported locations, a "location /" value must not tighten them: they had
	// the snippet's own value or NPM's 2000 MB and 60 s, and Corvus applies one value to all.
	for _, c := range []struct{ cfg, upload, timeout string }{
		{"location / { client_max_body_size 5m; }", "2000", "nil"},
		{"location / { client_max_body_size 4g; }", "4096", "nil"},
		{"location / { client_max_body_size 0; }", "0", "nil"},
		{"client_max_body_size 50m; location / { client_max_body_size 5m; }", "50", "nil"},
		{"client_max_body_size 0; location / { client_max_body_size 5m; }", "0", "nil"},
		{"client_max_body_size 5m;", "5", "nil"}, // the snippet's level applied to every location in NPM too
		{"location / { client_max_body_size 5x; }", "nil", "nil"},
		{"proxy_read_timeout 600s; location / { proxy_read_timeout 100s; }", "nil", "600"},
		{"location / { proxy_read_timeout 900s; }", "nil", "900"},
		{"location / { proxy_read_timeout 30s; }", "nil", "nil"},
	} {
		u, to := keptLimits(c.cfg, 60, true)
		if ptr(u) != c.upload || ptr(to) != c.timeout {
			t.Errorf("%q (other locations): upload %s timeout %s, want %s %s", c.cfg, ptr(u), ptr(to), c.upload, c.timeout)
		}
	}
	// without other locations the same "location /" values win
	if u, to := keptLimits("proxy_read_timeout 600s; location / { client_max_body_size 5m; proxy_read_timeout 100s; }", 60, false); ptr(u) != "5" || ptr(to) != "100" {
		t.Errorf("location / without other locations: upload %s timeout %s", ptr(u), ptr(to))
	}
	for _, v := range []string{"", " ", "s", "1x", "1h1h", "999999999999999999999d", "1y", "300 ", " 300s", "\t300s"} {
		if s, ok := nginxSeconds(v); ok {
			t.Errorf("nginxSeconds(%q) = %d, want not ok", v, s)
		}
	}
	if _, ok := nginxSizeMB(""); ok {
		t.Error(`nginxSizeMB("") ok`)
	}
}

// FuzzKeptLimits checks that no advanced configuration makes the readers panic or keep a
// value outside Corvus's limits.
func FuzzKeptLimits(f *testing.F) {
	for _, s := range []string{"client_max_body_size 64m; proxy_read_timeout 1h 30m;", "location / { proxy_send_timeout 2d; }",
		"client_max_body_size 99999999999999999999g;", "proxy_read_timeout 999999999d999999999h;"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, cfg string) {
		u, to := keptLimits(cfg, 60, len(cfg)%2 == 0)
		if u != nil && (*u < 0 || *u > validate.MaxUploadMB) {
			t.Fatalf("upload %d out of range for %q", *u, cfg)
		}
		if to != nil && (*to <= 60 || *to > validate.MaxUpstreamTimeoutS) {
			t.Fatalf("timeout %d out of range for %q", *to, cfg)
		}
		if s, ok := nginxSeconds(cfg); ok && (s < 0 || s > validate.MaxUpstreamTimeoutS) {
			t.Fatalf("nginxSeconds(%q) = %d", cfg, s)
		}
		if mb, ok := nginxSizeMB(cfg); ok && (mb < 0 || mb > validate.MaxUploadMB) {
			t.Fatalf("nginxSizeMB(%q) = %d", cfg, mb)
		}
	})
}

// Read keeps the limits of a proxy host's advanced configuration that it does not import,
// with the WebSocket host's longer default in mind, and says so in the host's warning.
func TestReadKeepsLimitsOfDroppedConfig(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	os.MkdirAll(data, 0o755)
	db, err := sql.Open("sqlite", filepath.Join(data, "database.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(npmSchema + `
INSERT INTO proxy_host VALUES (10, '["up.example.com"]', 'http', 'u', 80, 0, 0, 0, 0, 0, 0, 1,
  'location / { client_max_body_size 0; proxy_read_timeout 3600s; include /etc/nginx/conf.d/include/proxy.conf; }', '[]', 0);
INSERT INTO proxy_host VALUES (11, '["ws.example.com"]', 'http', 'w', 80, 0, 0, 0, 0, 1, 0, 1,
  'proxy_read_timeout 600s; proxy_pass $forward_scheme://$server:$port;', '[]', 0);
`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	snap, err := Read(context.Background(), Source{DataDir: data, LetsEncryptDir: filepath.Join(data, "le")})
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]Host{}
	for _, h := range snap.ProxyHosts {
		got[h.NPMID] = h
	}
	up, ws := got[10], got[11]
	if up.AdvancedConfig != "" || up.MaxUploadMB == nil || *up.MaxUploadMB != 0 || up.UpstreamTimeoutS == nil || *up.UpstreamTimeoutS != 3600 ||
		len(up.Warnings) != 1 || !strings.HasSuffix(up.Warnings[0], "its upload size limit (unlimited) and upstream timeout (3600 s) were kept as host settings") {
		t.Fatalf("location / host: %+v", up)
	}
	// 600 s is shorter than the hour a WebSocket host gets in Corvus: nothing to keep
	if ws.AdvancedConfig != "" || ws.MaxUploadMB != nil || ws.UpstreamTimeoutS != nil ||
		len(ws.Warnings) != 1 || !strings.HasSuffix(ws.Warnings[0], "was not imported") {
		t.Fatalf("WebSocket host: %+v", ws)
	}
}

func TestDroppedAdvancedWarning(t *testing.T) {
	zero, mb, sec := 0, 64, 300
	const base = "advanced configuration references NPM-specific variables/includes and was not imported"
	for _, c := range []struct {
		upload, timeout *int
		want            string
	}{
		{nil, nil, base},
		{&zero, nil, base + "; its upload size limit (unlimited) was kept as a host setting"},
		{&mb, &sec, base + "; its upload size limit (64 MB) and upstream timeout (300 s) were kept as host settings"},
		{nil, &sec, base + "; its upstream timeout (300 s) was kept as a host setting"},
	} {
		if got := droppedAdvancedWarning(c.upload, c.timeout); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

// The preview's Forward display must show the host after the path is stripped,
// not the raw NPM value (#1038).
func TestForwardDisplayUsesCleanedHost(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	os.MkdirAll(data, 0o755)
	db, err := sql.Open("sqlite", filepath.Join(data, "database.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(npmSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO proxy_host (id, domain_names, forward_scheme, forward_host, forward_port, ssl_forced, block_exploits, allow_websocket_upgrade, http2_support, enabled, advanced_config, locations)
		VALUES (99, '["path.example.com"]', 'http', 'backend/v1/', 8080, 1, 1, 1, 1, 1, '', '[]')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	snap, err := Read(context.Background(), Source{DataDir: data})
	if err != nil {
		t.Fatal(err)
	}
	var h Host
	found := false
	for _, x := range snap.ProxyHosts {
		if x.NPMID == 99 {
			h, found = x, true
		}
	}
	if !found {
		t.Fatalf("host 99 not found among %d hosts", len(snap.ProxyHosts))
	}
	if h.ForwardHost != "backend" || h.Forward != "http://backend:8080" {
		t.Fatalf("display should use cleaned host: host=%q forward=%q", h.ForwardHost, h.Forward)
	}
	if len(h.Warnings) != 1 || !strings.Contains(h.Warnings[0], "forward host contains a path") {
		t.Fatalf("missing path warning: %v", h.Warnings)
	}
}
