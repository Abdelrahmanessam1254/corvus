package api

import (
	"context"
	"testing"
	"time"

	"corvus/control/internal/store"
)

// The http3 host field: off on create unless asked for, kept when an update leaves it
// out, refused without a certificate; NPM imports never switch it on.
func TestProxyHostHTTP3Field(t *testing.T) {
	e := newFullEnv(t)
	ctx := context.Background()
	cert := &store.Certificate{Name: "c", Kind: "custom", Domains: []string{"h3.example.com"}, NotAfter: time.Now().Add(24 * time.Hour)}
	if err := e.s.Store.CreateCertificate(ctx, cert); err != nil {
		t.Fatal(err)
	}
	host := func(extra map[string]any) map[string]any {
		m := map[string]any{"domains": []string{"h3.example.com"}, "forward_host": "app", "forward_port": 80}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	created := objOf(t, e.must(201, "POST", "/api/proxy-hosts", host(map[string]any{"certificate_id": cert.ID})), "proxy_host")
	id := itoa(int64(created["id"].(float64)))
	if created["http3"] != false {
		t.Fatalf("default: %v", created["http3"])
	}
	upd := objOf(t, e.must(200, "PUT", "/api/proxy-hosts/"+id, host(map[string]any{"certificate_id": cert.ID, "http3": true})), "proxy_host")
	if upd["http3"] != true {
		t.Fatalf("update: %v", upd["http3"])
	}
	upd = objOf(t, e.must(200, "PUT", "/api/proxy-hosts/"+id, host(map[string]any{"certificate_id": cert.ID, "notes": "x"})), "proxy_host")
	if upd["http3"] != true {
		t.Fatalf("an update without the field must keep it: %v", upd["http3"])
	}
	// removing the certificate while HTTP/3 is on is refused
	code, m := e.call("PUT", "/api/proxy-hosts/"+id, host(nil))
	if code != 422 || len(fieldErrsOf(m)) != 1 || fieldErrsOf(m)[0] != (fieldErr{"http3", "needs_certificate"}) {
		t.Fatalf("without a certificate: %d %v", code, m)
	}
	code, m = e.call("POST", "/api/proxy-hosts", map[string]any{"domains": []string{"plain.example.com"}, "forward_host": "app", "forward_port": 80, "http3": true})
	if code != 422 || len(fieldErrsOf(m)) != 1 || fieldErrsOf(m)[0] != (fieldErr{"http3", "needs_certificate"}) {
		t.Fatalf("create without a certificate: %d %v", code, m)
	}
	upd = objOf(t, e.must(200, "PUT", "/api/proxy-hosts/"+id, host(map[string]any{"http3": false})), "proxy_host")
	if upd["http3"] != false || upd["certificate_id"] != nil {
		t.Fatalf("switched off with the certificate removed: %v", upd)
	}
}

// The network settings show what the gateway was started with: HTTP/3 allowed or not,
// the port announced, and the compression algorithms.
func TestNetworkViewHTTP3(t *testing.T) {
	e := newFullEnv(t)
	m := e.must(200, "GET", "/api/settings/network", nil)
	h3 := objOf(t, m, "http3")
	if h3["enabled"] != false || h3["port"].(float64) != 443 {
		t.Fatalf("http3: %v", h3)
	}
	// nil = the default, gzip only
	if c, _ := m["compression"].([]any); len(c) != 1 || c[0] != "gzip" {
		t.Fatalf("compression: %v", m["compression"])
	}
	e.s.Paths.HTTP3, e.s.Paths.HTTP3Port, e.s.Paths.Compression = true, 8443, []string{"gzip", "br", "zstd"}
	m = e.must(200, "GET", "/api/settings/network", nil)
	if h3 := objOf(t, m, "http3"); h3["enabled"] != true || h3["port"].(float64) != 8443 {
		t.Fatalf("http3: %v", h3)
	}
	if c, _ := m["compression"].([]any); len(c) != 3 || c[1] != "br" {
		t.Fatalf("compression: %v", m["compression"])
	}
}
