package main

import "testing"

// CORVUS_ADMIN_LISTEN: a port, ":port" or "host:port"; anything else stops startup.
func TestAdminListenAddr(t *testing.T) {
	for _, c := range []struct {
		raw  string
		addr string
		port int
		ok   bool
	}{
		{"9443", ":9443", 9443, true},
		{":9443", ":9443", 9443, true},
		{"127.0.0.1:9443", "127.0.0.1:9443", 9443, true},
		{"[::1]:9443", "[::1]:9443", 9443, true},
		{" :9443 ", ":9443", 9443, true},
		{":0", "", 0, false},
		{":99999", "", 0, false},
		{":https", "", 0, false},
		{"host:", "", 0, false},
		{"abc", "", 0, false},
		{"", "", 0, false},
	} {
		addr, port, err := adminListenAddr(c.raw)
		if (err == nil) != c.ok || addr != c.addr || port != c.port {
			t.Errorf("%q: %q %d %v, want %q %d ok=%v", c.raw, addr, port, err, c.addr, c.port, c.ok)
		}
	}
}
