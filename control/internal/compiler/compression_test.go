package compiler

import (
	"regexp"
	"strings"
	"testing"

	"corvus/control/internal/store"
)

// typesOf returns the MIME types of an "<algorithm>_types" directive.
func typesOf(t *testing.T, conf, directive string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)\n\s*` + directive + ` ([^;]+);`).FindStringSubmatch(conf)
	if m == nil {
		t.Fatalf("no %s in\n%s", directive, conf)
	}
	return strings.Join(strings.Fields(m[1]), " ")
}

// With all three algorithms offered, gzip, Brotli and Zstandard have the same types and
// minimum length; a host with compression off turns all three off; an advanced
// configuration keeps its own directives; "gzip off;" there, at any depth, means no Brotli
// or Zstandard for the host either.
func TestRenderCompression(t *testing.T) {
	ctx, st, p, _, dir := h3Env(t)
	p.Compression = []string{"gzip", "br", "zstd"}
	saveHosts(t, ctx, st,
		&store.ProxyHost{Domains: []string{"on.example.com"}, Enabled: true, Gzip: true},                                               // 1
		&store.ProxyHost{Domains: []string{"off.example.com"}, Enabled: true},                                                          // 2
		&store.ProxyHost{Domains: []string{"own.example.com"}, Enabled: true, AdvancedConfig: "brotli on;\nzstd_comp_level 9;"},        // 3
		&store.ProxyHost{Domains: []string{"npm.example.com"}, Enabled: true, Gzip: true, AdvancedConfig: "gzip off;"},                 // 4
		&store.ProxyHost{Domains: []string{"loc.example.com"}, Enabled: true, Gzip: true, AdvancedConfig: "location /x { gzip off; }"}, // 5
	)
	files := renderAll(t, ctx, st, p, dir, "v1")
	main := files["nginx.conf"]
	mustContain(t, "nginx.conf", main, "gzip on;", "gzip_comp_level 5;", "gzip_min_length 1024;", "gzip_proxied any;", "gzip_vary on;",
		"brotli on;", "brotli_comp_level 5;", "brotli_window 256k;", "brotli_min_length 1024;", "zstd on;", "zstd_comp_level 1;", "zstd_min_length 1024;")
	gz := typesOf(t, main, "gzip_types")
	if !strings.Contains(gz, "application/json") || strings.Contains(gz, "text/event-stream") {
		t.Errorf("gzip_types %q", gz)
	}
	for _, d := range []string{"brotli_types", "zstd_types"} {
		if got := typesOf(t, main, d); got != gz {
			t.Errorf("%s %q, want the gzip types %q", d, got, gz)
		}
	}
	mustNotContain(t, "hosts/1.conf", files["hosts/1.conf"], " off;\n    # Security")
	for _, d := range []string{"gzip off;", "brotli off;", "zstd off;"} {
		mustNotContain(t, "hosts/1.conf", files["hosts/1.conf"], d)
	}
	// "gzip off;" in a nested location of the advanced configuration: Brotli and Zstandard
	// off for the whole host, gzip left as the operator set it
	mustContain(t, "hosts/5.conf", files["hosts/5.conf"], "    brotli off;\n    zstd off;\n")
	mustNotContain(t, "hosts/5.conf", files["hosts/5.conf"], "    gzip off;\n")
	mustContain(t, "hosts/2.conf", files["hosts/2.conf"], "    gzip off;\n    brotli off;\n    zstd off;\n")
	// the advanced configuration's own brotli stays (no duplicate); zstd_comp_level is not
	// the switch, so zstd is still turned off
	mustContain(t, "hosts/3.conf", files["hosts/3.conf"], "    gzip off;\n    zstd off;\n")
	mustNotContain(t, "hosts/3.conf", files["hosts/3.conf"], "brotli off;")
	mustContain(t, "hosts/4.conf", files["hosts/4.conf"], "    brotli off;\n    zstd off;\n")
	if n := strings.Count(files["hosts/4.conf"], "gzip off;"); n != 1 {
		t.Errorf("hosts/4.conf: %d gzip off", n)
	}
}

// CORVUS_COMPRESSION limits the algorithms: "gzip" renders exactly the configuration of
// the releases before Brotli and Zstandard; without gzip, Vary is still sent.
func TestRenderCompressionSubset(t *testing.T) {
	ctx, st, p, _, dir := h3Env(t)
	saveHosts(t, ctx, st, &store.ProxyHost{Domains: []string{"off.example.com"}, Enabled: true})
	p.Compression = []string{"gzip"}
	files := renderAll(t, ctx, st, p, dir, "v1")
	mustNotContain(t, "nginx.conf", files["nginx.conf"], "brotli", "zstd")
	mustContain(t, "nginx.conf", files["nginx.conf"], "    gzip on;\n    gzip_comp_level 5;\n    gzip_min_length 1024;\n    gzip_proxied any;\n    gzip_vary on;\n    gzip_types text/plain")
	mustContain(t, "hosts/1.conf", files["hosts/1.conf"], "    gzip off;\n\n")

	p.Compression = []string{"br"}
	files = renderAll(t, ctx, st, p, dir, "v2")
	mustNotContain(t, "nginx.conf", files["nginx.conf"], "gzip on;", "gzip_types", "zstd on;", "zstd_")
	mustContain(t, "nginx.conf", files["nginx.conf"], "gzip_vary on;", "brotli on;")
	mustContain(t, "hosts/1.conf", files["hosts/1.conf"], "    brotli off;\n\n")

	p.Compression = []string{}
	files = renderAll(t, ctx, st, p, dir, "v3")
	mustNotContain(t, "nginx.conf", files["nginx.conf"], "gzip on;", "brotli", "zstd")
	mustNotContain(t, "hosts/1.conf", files["hosts/1.conf"], " off;\n\n")
}

func TestCompressionHelpers(t *testing.T) {
	if !KnownCompression("br") || KnownCompression("deflate") || KnownCompression("brotli") {
		t.Error("KnownCompression")
	}
	var p Paths
	if !p.Compresses("gzip") || p.Compresses("br") || p.Compresses("zstd") || p.Compresses("lz4") {
		t.Error("nil Compression must offer the default, gzip only")
	}
	p.HTTPSPort = 443
	if p.AltSvcPort() != 443 {
		t.Error("AltSvcPort default")
	}
	p.HTTP3Port = 8443
	if p.AltSvcPort() != 8443 {
		t.Error("AltSvcPort")
	}
}

// The default (nil Compression, CORVUS_COMPRESSION unset) renders gzip only, exactly the
// configuration of the releases before Brotli and Zstandard.
func TestRenderCompressionDefault(t *testing.T) {
	ctx, st, p, _, dir := h3Env(t)
	saveHosts(t, ctx, st,
		&store.ProxyHost{Domains: []string{"off.example.com"}, Enabled: true},
		&store.ProxyHost{Domains: []string{"loc.example.com"}, Enabled: true, Gzip: true, AdvancedConfig: "location /x { gzip off; }",
			Locations: []store.Location{{Path: "/y", ForwardScheme: "http", ForwardHost: "10.0.0.2", ForwardPort: 80, AdvancedConfig: "gzip off;"}}},
	)
	files := renderAll(t, ctx, st, p, dir, "v1")
	mustNotContain(t, "nginx.conf", files["nginx.conf"], "brotli", "zstd")
	mustContain(t, "nginx.conf", files["nginx.conf"], "    gzip on;\n    gzip_comp_level 5;\n    gzip_min_length 1024;\n    gzip_proxied any;\n    gzip_vary on;\n    gzip_types text/plain")
	mustContain(t, "hosts/1.conf", files["hosts/1.conf"], "    gzip off;\n\n")
	mustNotContain(t, "hosts/2.conf", files["hosts/2.conf"], "brotli", "zstd")
}

// A custom location whose advanced configuration has "gzip off;" (at any depth) also turns
// Brotli and Zstandard off in that location, unless it sets them itself; other locations
// keep compressing.
func TestRenderCompressionLocation(t *testing.T) {
	ctx, st, p, _, dir := h3Env(t)
	p.Compression = []string{"gzip", "br", "zstd"}
	loc := func(path, adv string) store.Location {
		return store.Location{Path: path, ForwardScheme: "http", ForwardHost: "10.0.0.2", ForwardPort: 80, AdvancedConfig: adv}
	}
	saveHosts(t, ctx, st, &store.ProxyHost{Domains: []string{"loc.example.com"}, Enabled: true, Gzip: true,
		Locations: []store.Location{
			loc("/plain", "gzip off;"),
			loc("/nested", "if ($arg_x) { gzip OFF; }"),
			loc("/own", "gzip off;\nbrotli on;"),
			loc("/on", "gzip on;"),
			loc("/comment", "# gzip off;\nproxy_buffering off;"),
		}})
	conf := fileOf(t, renderAll(t, ctx, st, p, dir, "v1"), "hosts/1.conf")
	block := func(path string) string {
		t.Helper()
		i := strings.Index(conf, "location "+path+" ")
		if i < 0 {
			i = strings.Index(conf, "location ^~ "+path+" ")
		}
		if i < 0 {
			t.Fatalf("no location %s in\n%s", path, conf)
		}
		rest := conf[i:]
		if j := strings.Index(rest[1:], "\n    location "); j >= 0 {
			rest = rest[:j+1]
		}
		return rest
	}
	off := "# \"gzip off;\" above: no Brotli or Zstandard here either.\n            brotli off;\n            zstd off;\n"
	mustContain(t, "/plain", block("/plain"), off)
	mustContain(t, "/nested", block("/nested"), off)
	mustContain(t, "/own", block("/own"), "# \"gzip off;\" above: no Brotli or Zstandard here either.\n            zstd off;\n")
	mustNotContain(t, "/own", block("/own"), "brotli off;")
	for _, path := range []string{"/on", "/comment"} {
		mustNotContain(t, path, block(path), "brotli off;", "zstd off;")
	}
	// the host itself keeps all three
	mustNotContain(t, "hosts/1.conf", conf, "    brotli off;\n    zstd off;\n\n")

	// only the algorithms the gateway offers are turned off
	p.Compression = []string{"gzip", "br"}
	conf = fileOf(t, renderAll(t, ctx, st, p, dir, "v2"), "hosts/1.conf")
	mustContain(t, "/plain", block("/plain"), "here either.\n            brotli off;\n")
	mustNotContain(t, "hosts/1.conf", conf, "zstd")
}

func fileOf(t *testing.T, m map[string]string, name string) string {
	t.Helper()
	s, ok := m[name]
	if !ok {
		t.Fatalf("no %s", name)
	}
	return s
}
