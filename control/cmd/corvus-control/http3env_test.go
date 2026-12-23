package main

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"corvus/control/internal/compiler"
)

// CORVUS_HTTP3: only "off" (any case) is the kill switch; unknown values keep HTTP/3
// allowed and are logged.
func TestHTTP3Allowed(t *testing.T) {
	for _, tc := range []struct {
		value    string
		want     bool
		wantWarn bool
	}{
		{"", true, false}, {"on", true, false}, {"ON", true, false}, {" off ", false, false}, {"Off", false, false},
		{"no", true, true}, {"0", true, true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			log := captureLog(t)
			if got := http3Allowed(tc.value); got != tc.want {
				t.Fatalf("http3Allowed(%q) = %v", tc.value, got)
			}
			checkWarning(t, log.String(), "CORVUS_HTTP3", trimmed(tc.value), "on", "on or off", tc.wantWarn)
		})
	}
}

func TestHTTP3Port(t *testing.T) {
	for _, tc := range []struct {
		value    string
		want     int
		wantWarn bool
	}{
		{"", 443, false}, {"8443", 8443, false}, {" 443 ", 443, false}, {"0", 443, true}, {"70000", 443, true}, {"udp", 443, true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			log := captureLog(t)
			if got := http3Port(tc.value, 443); got != tc.want {
				t.Fatalf("http3Port(%q) = %d", tc.value, got)
			}
			checkWarning(t, log.String(), "CORVUS_HTTP3_PORT", trimmed(tc.value), "443", "a port number from 1 to 65535", tc.wantWarn)
		})
	}
}

// CORVUS_HTTP3_RELOAD_DRAIN: seconds, "off" or 0 for workers that never leave the QUIC
// socket; empty and anything else is the default (0 in Paths), the latter with a warning.
func TestHTTP3ReloadDrain(t *testing.T) {
	off := compiler.HTTP3ReloadDrainOff
	for _, tc := range []struct {
		value    string
		want     int
		wantWarn bool
	}{
		{"", 0, false}, {"30", 30, false}, {" 600 ", 600, false}, {"1", 1, false},
		{"off", off, false}, {"OFF", off, false}, {"0", off, false},
		{"601", 0, true}, {"-1", 0, true}, {"10s", 0, true}, {"on", 0, true}, {"1.5", 0, true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			log := captureLog(t)
			if got := http3ReloadDrain(tc.value); got != tc.want {
				t.Fatalf("http3ReloadDrain(%q) = %d, want %d", tc.value, got, tc.want)
			}
			checkWarning(t, log.String(), "CORVUS_HTTP3_RELOAD_DRAIN", trimmed(tc.value),
				strconv.Itoa(compiler.DefaultHTTP3ReloadDrain), "off or seconds from 1 to 600", tc.wantWarn)
		})
	}
}

// CORVUS_COMPRESSION: words out of gzip, br and zstd (spaces or commas), "off" for none;
// empty is gzip only (Brotli and Zstandard are opt-in); an unknown word keeps the default
// (never switches compression off by a typo).
func TestCompressionSetting(t *testing.T) {
	def := []string{"gzip"}
	for _, tc := range []struct {
		value    string
		want     []string
		wantWarn bool
	}{
		{"", def, false},
		{"gzip br zstd", []string{"gzip", "br", "zstd"}, false},
		{"gzip", []string{"gzip"}, false},
		{"GZIP, br", []string{"gzip", "br"}, false},
		{"zstd zstd", []string{"zstd"}, false},
		{"off", []string{}, false},
		{"gzip brotli", def, true},
		{"gzip off", def, true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			log := captureLog(t)
			got := compressionSetting(tc.value)
			if !slices.Equal(got, tc.want) || got == nil {
				t.Fatalf("compressionSetting(%q) = %#v", tc.value, got)
			}
			out := log.String()
			warned := strings.Contains(out, "level=WARN") && strings.Contains(out, "key=CORVUS_COMPRESSION") &&
				strings.Contains(out, "default=gzip")
			if warned != tc.wantWarn {
				t.Fatalf("warning %v, want %v: %q", warned, tc.wantWarn, out)
			}
		})
	}
}

func trimmed(s string) string {
	for len(s) > 0 && s[0] == ' ' {
		s = s[1:]
	}
	for len(s) > 0 && s[len(s)-1] == ' ' {
		s = s[:len(s)-1]
	}
	return s
}
