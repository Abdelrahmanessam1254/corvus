package store

import (
	"context"
	"path/filepath"
	"testing"
)

// Upgrade: hosts stored before the HTTP/3 setting read it as off, so the gateway keeps
// listening on TCP only. The setting survives a save; a host saved without it is off.
func TestMigrationHTTP3DefaultOff(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "corvus.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`ALTER TABLE proxy_hosts DROP COLUMN http3`,
		`DELETE FROM schema_migrations WHERE version = '0046_proxy_http3'`,
		`INSERT INTO proxy_hosts(domains, forward_scheme, forward_host, forward_port, http2, created_at, updated_at)
		 VALUES ('["old.example.com"]', 'http', '10.0.0.5', 80, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
	} {
		if _, err := s.q.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	s.Close()

	s, err = Open(path) // the upgrade
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	hosts, err := s.ListProxyHosts(ctx)
	if err != nil || len(hosts) != 1 {
		t.Fatalf("hosts: %v %v", hosts, err)
	}
	old := hosts[0]
	if old.HTTP3 || !old.HTTP2 {
		t.Fatalf("an existing host must keep HTTP/3 off: %+v", old)
	}
	old.HTTP3 = true
	if err := s.SaveProxyHost(ctx, &old); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ProxyHostByID(ctx, old.ID); err != nil || !got.HTTP3 {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	old.HTTP3 = false
	if err := s.SaveProxyHost(ctx, &old); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ProxyHostByID(ctx, old.ID); got.HTTP3 {
		t.Fatal("HTTP/3 must switch off again")
	}
}

// The column is written and read the same way through the PostgreSQL dialect.
func TestHTTP3RoundTripDialects(t *testing.T) {
	for name, s := range map[string]*Store{"sqlite": openTest(t), "pg dialect": pgOverSQLite(t)} {
		ctx := context.Background()
		h := ProxyHost{Domains: []string{"h3.example.com"}, ForwardScheme: "http", ForwardHost: "app", ForwardPort: 80, HTTP3: true}
		if err := s.SaveProxyHost(ctx, &h); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		n := ProxyHost{Domains: []string{"tcp.example.com"}, ForwardScheme: "http", ForwardHost: "app", ForwardPort: 80}
		if err := s.SaveProxyHost(ctx, &n); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		a, _ := s.ProxyHostByID(ctx, h.ID)
		b, _ := s.ProxyHostByID(ctx, n.ID)
		if a == nil || b == nil || !a.HTTP3 || b.HTTP3 {
			t.Fatalf("%s: %+v %+v", name, a, b)
		}
	}
}
