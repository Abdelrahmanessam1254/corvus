package main

import (
	"testing"

	"corvus/control/internal/compiler"
)

// CORVUS_HEALTH_LISTEN: empty is off; a bad value, or a port Corvus already listens on,
// is logged and leaves it off.
func TestHealthListen(t *testing.T) {
	reserved := compiler.Paths{HTTPPort: 80, HTTPSPort: 443, StatusPort: 9180, ACMEPort: 9181,
		AdminPort: 9443, RedisPort: 6379}.ReservedPorts()
	for _, c := range []struct {
		raw  string
		addr string
		port int
	}{
		{"", "", 0},
		{"  ", "", 0},
		{":9200", ":9200", 9200},
		{"9200", ":9200", 9200},
		{"127.0.0.1:9200", "127.0.0.1:9200", 9200},
		{"[::1]:9201", "[::1]:9201", 9201},
		{" :9200 ", ":9200", 9200},
		{"localhost", "", 0},
		{":0", "", 0},
		{":70000", "", 0},
		{"host:port", "", 0},
		{"1.2.3.4:9200:1", "", 0},
		// ports Corvus itself listens on
		{":9443", "", 0},
		{"9180", "", 0},
		{"127.0.0.1:9181", "", 0},
		{":80", "", 0},
		{"[::]:443", "", 0},
		{":6379", "", 0},
		{":6380", ":6380", 6380},
	} {
		addr, port := healthListen(c.raw, reserved)
		if addr != c.addr || port != c.port {
			t.Errorf("%q: %q %d, want %q %d", c.raw, addr, port, c.addr, c.port)
		}
	}
}
