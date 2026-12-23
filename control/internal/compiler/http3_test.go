package compiler

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"corvus/control/internal/store"
)

// h3Env is a store with a certificate whose files exist, and Paths with HTTP/3 allowed.
func h3Env(t *testing.T) (context.Context, *store.Store, Paths, *int64, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "corvus.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	p := Paths{DataDir: filepath.ToSlash(dir), LuaDir: "/opt/corvus/lua", HTMLDir: "/opt/corvus/html", MimeTypes: "mime.types",
		Resolver: "127.0.0.11", HTTPPort: 80, HTTPSPort: 443, StatusPort: 9180, ACMEPort: 9181, HTTP3: true}
	cert := &store.Certificate{Name: "c", Kind: "custom", Domains: []string{"*.example.com"}, NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	if err := st.CreateCertificate(ctx, cert); err != nil {
		t.Fatal(err)
	}
	certDir := filepath.FromSlash(p.CertDir(cert.ID))
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(certDir, "fullchain.pem"), []byte("CERT"), 0o644)
	os.WriteFile(filepath.Join(certDir, "privkey.pem"), []byte("KEY"), 0o600)
	return ctx, st, p, &cert.ID, dir
}

// renderAll renders into dir/name and returns every file's text by relative path.
func renderAll(t *testing.T, ctx context.Context, st *store.Store, p Paths, dir, name string) map[string]string {
	t.Helper()
	out := filepath.Join(dir, name)
	if err := (&Compiler{P: p}).Render(ctx, st, out); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	filepath.WalkDir(out, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".conf") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(out, path)
		text := strings.ReplaceAll(string(b), filepath.ToSlash(out), "<dir>")
		files[filepath.ToSlash(rel)] = strings.ReplaceAll(text, `"`+name+`"`, `"<name>"`)
		return nil
	})
	return files
}

// quicListens counts, per address, the "listen <addr> quic" lines of a rendering and
// those with reuseport.
func quicListens(files map[string]string) (all, reuse map[string]int) {
	all, reuse = map[string]int{}, map[string]int{}
	re := regexp.MustCompile(`(?m)^\s*listen (\S+) quic( reuseport)?`)
	for _, text := range files {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			all[m[1]]++
			if m[2] != "" {
				reuse[m[1]]++
			}
		}
	}
	return all, reuse
}

func saveHosts(t *testing.T, ctx context.Context, st *store.Store, hosts ...*store.ProxyHost) {
	t.Helper()
	for _, h := range hosts {
		if h.ForwardHost == "" {
			h.ForwardScheme, h.ForwardHost, h.ForwardPort = "http", "app", 8080
		}
		if err := st.SaveProxyHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
}

func mustContain(t *testing.T, what, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("%s: missing %q\n%s", what, w, text)
		}
	}
}

func mustNotContain(t *testing.T, what, text string, deny ...string) {
	t.Helper()
	for _, d := range deny {
		if strings.Contains(text, d) {
			t.Errorf("%s: unexpected %q\n%s", what, d, text)
		}
	}
}

var h3Words = []string{"quic", "http3", "Alt-Svc", "alt_svc", "ssl_early_data", "return 421", "h3reload"}

// No host with HTTP/3: nothing HTTP/3-related is rendered, and allowing HTTP/3
// gateway-wide changes nothing by itself (the rendering is the same as with it off).
func TestRenderHTTP3NoHost(t *testing.T) {
	ctx, st, p, cert, dir := h3Env(t)
	saveHosts(t, ctx, st,
		&store.ProxyHost{Domains: []string{"a.example.com"}, Enabled: true, CertificateID: cert, HTTP2: true, Gzip: true},
		&store.ProxyHost{Domains: []string{"plain.example.com"}, Enabled: true, Gzip: true})
	on := renderAll(t, ctx, st, p, dir, "va")
	for name, text := range on {
		mustNotContain(t, name, text, h3Words...)
	}
	off := p
	off.HTTP3 = false
	offFiles := renderAll(t, ctx, st, off, dir, "vb")
	if len(offFiles) != len(on) {
		t.Fatalf("files: %d vs %d", len(offFiles), len(on))
	}
	for name, text := range offFiles {
		if text != on[name] {
			t.Errorf("%s differs with HTTP/3 allowed but unused by any host:\n%s\n----\n%s", name, text, on[name])
		}
	}
}

// One TLS host with HTTP/3: a plain quic listen in the host, the only reuseport on the
// default server, Alt-Svc, Retry, no 0-RTT, and 421 for coalesced requests.
func TestRenderHTTP3OneHost(t *testing.T) {
	ctx, st, p, cert, dir := h3Env(t)
	saveHosts(t, ctx, st,
		&store.ProxyHost{Domains: []string{"h3.example.com"}, Enabled: true, CertificateID: cert, HTTP2: true, HTTP3: true, Gzip: true},
		&store.ProxyHost{Domains: []string{"tcp.example.com"}, Enabled: true, CertificateID: cert, HTTP2: true, Gzip: true})
	files := renderAll(t, ctx, st, p, dir, "v1")
	mustContain(t, "hosts/1.conf", files["hosts/1.conf"], "listen 443 ssl;", "listen 443 quic;\n", "http3 on;", `more_set_headers "Alt-Svc: $corvus_alt_svc";`)
	mustNotContain(t, "hosts/1.conf", files["hosts/1.conf"], "reuseport", "[::]")
	mustNotContain(t, "hosts/2.conf", files["hosts/2.conf"], h3Words...)
	mustContain(t, "nginx.conf", files["nginx.conf"],
		"listen 443 quic reuseport default_server;", "quic_retry on;", "ssl_early_data off;",
		`map "$https:$server_port" $corvus_alt_svc {`, `"on:443" 'h3=":443"; ma=86400';`,
		"if ($http3) { return 421; }", "ssl_reject_handshake on;",
		// a worker that shuts down leaves the QUIC socket (#1122): started per worker,
		// with the port nginx listens on, the default drain time and the grace time
		"    init_worker_by_lua_block {\n        require(\"corvus.h3reload\").start(443, 600, 2)\n    }\n")
	// a key that stays across reloads would make both worker generations send stateless
	// resets clients accept; the idle timeout and worker_shutdown_timeout are not shortened
	mustNotContain(t, "nginx.conf", files["nginx.conf"], "[::]", "quic_host_key ", "quic_bpf")
	if n := strings.Count(files["nginx.conf"], "init_worker_by_lua_block"); n != 1 {
		t.Errorf("init_worker_by_lua_block rendered %d times in nginx.conf, want once (http block)", n)
	}
	all, reuse := quicListens(files)
	if all["443"] != 2 || reuse["443"] != 1 {
		t.Errorf("quic listens %v, reuseport %v", all, reuse)
	}
}

// CORVUS_HTTP3_RELOAD_DRAIN: the drain time is rendered as set (at most the
// worker_shutdown_timeout), and "off" renders nothing of corvus/h3reload.lua, so that
// workers behave as in 1.12.2 and earlier.
func TestRenderHTTP3ReloadDrain(t *testing.T) {
	for _, tc := range []struct {
		drain int
		want  string
	}{
		{0, "start(443, 600, 2)"}, {30, "start(443, 30, 2)"}, {1, "start(443, 1, 2)"},
		{600, "start(443, 600, 2)"}, {9000, "start(443, 600, 2)"}, {HTTP3ReloadDrainOff, ""},
	} {
		ctx, st, p, cert, dir := h3Env(t)
		p.HTTP3ReloadDrain = tc.drain
		saveHosts(t, ctx, st,
			&store.ProxyHost{Domains: []string{"h3.example.com"}, Enabled: true, CertificateID: cert, HTTP2: true, HTTP3: true, Gzip: true})
		conf := renderAll(t, ctx, st, p, dir, "v1")["nginx.conf"]
		if tc.want == "" {
			mustNotContain(t, "nginx.conf (drain off)", conf, "h3reload", "init_worker_by_lua_block")
			mustContain(t, "nginx.conf (drain off)", conf, "listen 443 quic reuseport default_server;")
			continue
		}
		mustContain(t, "nginx.conf", conf, `require("corvus.h3reload").`+tc.want+"\n")
	}
}

// Several HTTP/3 hosts, IPv6, a custom Alt-Svc port: reuseport stays exactly once per
// address; disabled hosts, hosts without HTTP/3 and hosts whose certificate files are
// not there yet get no quic listen.
func TestRenderHTTP3ManyHostsIPv6(t *testing.T) {
	ctx, st, p, cert, dir := h3Env(t)
	pending := &store.Certificate{Name: "pending", Kind: "acme", Domains: []string{"wait.example.com"}, NotAfter: time.Now().Add(time.Hour)}
	if err := st.CreateCertificate(ctx, pending); err != nil {
		t.Fatal(err)
	}
	saveHosts(t, ctx, st,
		&store.ProxyHost{Domains: []string{"a.example.com"}, Enabled: true, CertificateID: cert, HTTP3: true},                  // 1
		&store.ProxyHost{Domains: []string{"b.example.com", "c.example.com"}, Enabled: true, CertificateID: cert, HTTP3: true}, // 2
		&store.ProxyHost{Domains: []string{"d.example.com"}, Enabled: true, CertificateID: cert, HTTP3: true, HTTP2: true},     // 3
		&store.ProxyHost{Domains: []string{"tcp.example.com"}, Enabled: true, CertificateID: cert},                             // 4
		&store.ProxyHost{Domains: []string{"off.example.com"}, Enabled: false, CertificateID: cert, HTTP3: true},               // 5
		&store.ProxyHost{Domains: []string{"wait.example.com"}, Enabled: true, CertificateID: &pending.ID, HTTP3: true},        // 6
	)
	p.IPv6, p.HTTP3Port = true, 8443
	files := renderAll(t, ctx, st, p, dir, "v1")
	all, reuse := quicListens(files)
	if all["443"] != 4 || all["[::]:443"] != 4 || reuse["443"] != 1 || reuse["[::]:443"] != 1 || len(all) != 2 {
		t.Errorf("quic listens %v, reuseport %v", all, reuse)
	}
	for _, f := range []string{"hosts/1.conf", "hosts/2.conf", "hosts/3.conf"} {
		mustContain(t, f, files[f], "listen 443 quic;\n", "listen [::]:443 quic;\n", "http3 on;")
		mustNotContain(t, f, files[f], "reuseport")
	}
	for _, f := range []string{"hosts/4.conf", "hosts/6.conf"} {
		mustNotContain(t, f, files[f], h3Words...)
	}
	if _, ok := files["hosts/5.conf"]; ok {
		t.Error("a disabled host is rendered")
	}
	mustContain(t, "nginx.conf", files["nginx.conf"], "listen [::]:443 quic reuseport default_server;", `'h3=":8443"; ma=86400'`, "# HTTP/3 (3 host(s))")
}

// The gateway-wide switch (CORVUS_HTTP3=off) wins over the hosts.
func TestRenderHTTP3GatewayOff(t *testing.T) {
	ctx, st, p, cert, dir := h3Env(t)
	saveHosts(t, ctx, st, &store.ProxyHost{Domains: []string{"h3.example.com"}, Enabled: true, CertificateID: cert, HTTP3: true})
	p.HTTP3 = false
	for name, text := range renderAll(t, ctx, st, p, dir, "v1") {
		mustNotContain(t, name, text, h3Words...)
	}
}

// PROXY protocol listeners carry no QUIC, and Alt-Svc is only announced for the HTTPS
// port itself.
func TestRenderHTTP3ProxyProtocol(t *testing.T) {
	ctx, st, p, cert, dir := h3Env(t)
	saveHosts(t, ctx, st, &store.ProxyHost{Domains: []string{"h3.example.com"}, Enabled: true, CertificateID: cert, HTTP3: true})
	pp := store.ProxyProtocol{Enabled: true, HTTPPort: 8080, HTTPSPort: 8444, Trusted: []string{"10.0.0.0/8"}}
	if err := st.SetNetwork(ctx, store.NetworkSettings{TrustedProxies: []string{}, RealIPHeader: "X-Forwarded-For", ProxyProtocol: pp}); err != nil {
		t.Fatal(err)
	}
	files := renderAll(t, ctx, st, p, dir, "v1")
	mustContain(t, "hosts/1.conf", files["hosts/1.conf"], "listen 8444 ssl proxy_protocol;", "listen 443 quic;")
	all, _ := quicListens(files)
	if len(all) != 1 || all["443"] != 2 {
		t.Errorf("quic listens %v", all)
	}
	mustNotContain(t, "nginx.conf", files["nginx.conf"], `"on:8444"`)
}
