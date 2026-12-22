package main

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/go-acme/lego/v4/challenge/dns01"
)

func TestDefaultResolver(t *testing.T) {
	cases := map[string]string{
		"nameserver 127.0.0.11\noptions ndots:0\n":     "127.0.0.11", // Docker network
		"# systemd\nnameserver 127.0.0.53\nsearch x\n": "127.0.0.53", // network_mode: host
		"nameserver 2001:4860:4860::8888\n":            "[2001:4860:4860::8888]",
		"":                                             "127.0.0.11",
	}
	for body, want := range cases {
		p := filepath.Join(t.TempDir(), "resolv.conf")
		os.WriteFile(p, []byte(body), 0o644)
		if got := defaultResolver(p); got != want {
			t.Errorf("%q: got %q, want %q", body, got, want)
		}
	}
	if got := defaultResolver(filepath.Join(t.TempDir(), "missing")); got != "127.0.0.11" {
		t.Errorf("missing file: got %q", got)
	}
}

// CORVUS_RESOLVER: good values are normalized for nginx; one bad entry means the default
// for the whole value, with one warning.
func TestResolverSetting(t *testing.T) {
	const def = "127.0.0.11"
	for _, tc := range []struct {
		raw      string
		want     string
		wantWarn bool
	}{
		{raw: "", want: def},
		{raw: "1.1.1.1", want: "1.1.1.1"},
		{raw: "9.9.9.9:5353", want: "9.9.9.9:5353"},
		{raw: "1.1.1.1:65535", want: "1.1.1.1:65535"},
		{raw: "2001:4860:4860::8888", want: "[2001:4860:4860::8888]"},
		{raw: "[2001:4860:4860::8888]", want: "[2001:4860:4860::8888]"},
		{raw: "[::1]:53", want: "[::1]:53"},
		{raw: "dns.example.com", want: "dns.example.com"},
		{raw: "DNS.example.com:5353", want: "DNS.example.com:5353"},
		{raw: "my_dns", want: "my_dns"}, // a Compose service name
		{raw: "app_dns_1:5353", want: "app_dns_1:5353"},
		{raw: "1.1.1.1,8.8.8.8", want: "1.1.1.1 8.8.8.8"},
		{raw: "1.1.1.1 ,  ::1\t[::1]:53", want: "1.1.1.1 [::1] [::1]:53"},

		{raw: ",", want: def, wantWarn: true},
		{raw: "1.1.1.1;", want: def, wantWarn: true},
		{raw: "1.1.1.1{}", want: def, wantWarn: true},
		{raw: "1.1.1.1 valid=10s", want: def, wantWarn: true},
		{raw: "bad/one bad/two", want: def, wantWarn: true}, // still one warning
		{raw: "1.1.1.1:", want: def, wantWarn: true},
		{raw: "1.1.1.1:0", want: def, wantWarn: true},
		{raw: "1.1.1.1:99999", want: def, wantWarn: true},
		{raw: "1.1.1.999", want: def, wantWarn: true},
		{raw: "http://1.1.1.1", want: def, wantWarn: true},
		{raw: "*.example.com", want: def, wantWarn: true},
		{raw: "[1.1.1.1]", want: def, wantWarn: true},
		{raw: "[::1", want: def, wantWarn: true},
		{raw: "[::1]53", want: def, wantWarn: true},
		{raw: "[", want: def, wantWarn: true},
		{raw: ":53", want: def, wantWarn: true},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			out := captureLog(t)
			if got := resolverSetting(tc.raw, def); got != tc.want {
				t.Errorf("CORVUS_RESOLVER=%q: got %q, want %q", tc.raw, got, tc.want)
			}
			logged := tc.raw
			if strings.ContainsAny(logged, " =") { // slog quotes these values
				logged = strconv.Quote(logged)
			}
			checkWarning(t, out.String(), "CORVUS_RESOLVER", logged, def,
				"IP addresses or host names, separated by spaces", tc.wantWarn)
		})
	}
}

func TestIPv6Settings(t *testing.T) {
	yes := func() bool { return true }
	no := func() bool { return false }
	cases := []struct {
		mode             string
		avail            func() bool
		listen, resolver bool
	}{
		{"", yes, true, false},
		{"auto", no, false, false},
		{"AUTO", yes, true, false},
		{"on", no, true, true},
		{"1", yes, true, true},
		{"off", yes, false, false},
		{"false", yes, false, false},
	}
	for _, c := range cases {
		l, r := ipv6Settings(c.mode, c.avail)
		if l != c.listen || r != c.resolver {
			t.Errorf("%q: got listen=%v resolver=%v", c.mode, l, r)
		}
	}
}

// CORVUS_ACME_RESOLVER: read like CORVUS_RESOLVER, but handed to lego as host:port with an
// IPv6 address bracketed once; lego's own ParseNameservers must then leave every entry as it is.
func TestAcmeNameservers(t *testing.T) {
	for _, tc := range []struct {
		raw      string
		want     []string
		wantWarn bool
	}{
		{raw: ""},
		{raw: "1.1.1.1", want: []string{"1.1.1.1:53"}},
		{raw: "1.1.1.1:5353", want: []string{"1.1.1.1:5353"}},
		{raw: "2001:db8::1", want: []string{"[2001:db8::1]:53"}},
		{raw: "[2001:db8::1]", want: []string{"[2001:db8::1]:53"}},
		{raw: "[2001:db8::1]:5353", want: []string{"[2001:db8::1]:5353"}},
		{raw: "dns.example.com", want: []string{"dns.example.com:53"}},
		{raw: "1.1.1.1 1.0.0.1", want: []string{"1.1.1.1:53", "1.0.0.1:53"}},
		{raw: "1.1.1.1,1.0.0.1", want: []string{"1.1.1.1:53", "1.0.0.1:53"}},
		{
			raw:  "1.1.1.1  2001:db8::1\t[2001:db8::2]:5353 dns.example.com:5353",
			want: []string{"1.1.1.1:53", "[2001:db8::1]:53", "[2001:db8::2]:5353", "dns.example.com:5353"},
		},
		// one bad entry drops the whole value: lego keeps the system resolvers
		{raw: "1.1.1.1 bad/one", wantWarn: true},
		{raw: "1.1.1.1:0", wantWarn: true},
		{raw: "[2001:db8::1", wantWarn: true},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			out := captureLog(t)
			got := acmeNameservers(tc.raw)
			if !slices.Equal(got, tc.want) {
				t.Errorf("CORVUS_ACME_RESOLVER=%q: got %q, want %q", tc.raw, got, tc.want)
			}
			if lego := dns01.ParseNameservers(got); !slices.Equal(lego, got) {
				t.Errorf("lego rewrites %q to %q", got, lego)
			}
			logged := tc.raw
			if strings.ContainsAny(logged, " =") {
				logged = strconv.Quote(logged)
			}
			checkWarning(t, out.String(), "CORVUS_ACME_RESOLVER", logged, "",
				"IP addresses or host names, separated by spaces", tc.wantWarn)
		})
	}
}
