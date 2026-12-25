package main

import "testing"

// CORVUS_REDIS_PORT: a whole number 1-65535; empty means the built-in default.
func TestRedisPortValue(t *testing.T) {
	for _, c := range []struct {
		raw  string
		port string
		n    int
		ok   bool
	}{
		{"", "6379", 6379, true},
		{"6380", "6380", 6380, true},
		{" 6380 ", "6380", 6380, true},
		{"abc", "", 0, false},
		{"0", "", 0, false},
		{"65536", "", 0, false},
		{"6379/tcp", "", 0, false},
		{"-1", "", 0, false},
	} {
		port, n, err := redisPortValue(c.raw)
		if (err == nil) != c.ok || port != c.port || n != c.n {
			t.Errorf("%q: %q %d %v, want %q %d ok=%v", c.raw, port, n, err, c.port, c.n, c.ok)
		}
	}
}
