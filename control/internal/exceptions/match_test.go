package exceptions

import (
	"bufio"
	"os"
	"strings"
	"testing"

	"corvus/control/internal/ipset"
	"corvus/control/internal/store"
	"corvus/control/internal/traffic"
)

// The vectors the gateway's tests read too (gateway/test/exceptions_test.lua): the
// preview normalises paths and tests "under" as corvus/args.lua and corvus/cond.lua do.
func TestSharedVectors(t *testing.T) {
	f, err := os.Open("../../../gateway/test/testdata/exceptions.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fs := strings.Split(line, "\t")
		for i := range fs {
			if fs[i] == "-" {
				fs[i] = ""
			}
		}
		switch fs[0] {
		case "norm":
			if got := NormalizePath(fs[1]); got != fs[2] {
				t.Errorf("NormalizePath(%q) = %q, want %q", fs[1], got, fs[2])
			}
		case "under":
			if got := Under(fs[1], fs[2]); got != (fs[3] == "true") {
				t.Errorf("Under(%q, %q) = %v", fs[1], fs[2], got)
			}
		default:
			t.Fatalf("unknown vector %q", line)
		}
		n++
	}
	if n < 20 {
		t.Fatalf("%d vectors", n)
	}
}

var testHosts = []store.ProxyHost{
	{ID: 1, Domains: []string{"shop.example", "www.shop.example"}},
	{ID: 2, Domains: []string{"api.example"}},
}

func exc(scope string, hosts []int64, conds ...store.Condition) *store.SecurityException {
	return &store.SecurityException{Scope: scope, HostIDs: hosts, Match: store.Expression{Groups: [][]store.Condition{conds}}, Skips: []string{"exploits:sqli"}}
}

func c(field, op string, v ...string) store.Condition {
	return store.Condition{Field: field, Operator: op, Value: v}
}

func TestMatcher(t *testing.T) {
	lists := func(id int64) (*ipset.Set, error) {
		if id != 7 {
			return nil, os.ErrNotExist
		}
		return ipset.FromEntries([]string{"198.51.100.0/24"})
	}
	rec := func(h, m, u, ip, cc string) *traffic.Record {
		return &traffic.Record{H: h, M: m, U: u, IP: ip, CC: cc}
	}
	for name, tc := range map[string]struct {
		e      *store.SecurityException
		r      *traffic.Record
		want   bool
		approx string
	}{
		"eq":                       {exc("hosts", []int64{1}, c("http.path_normalized", "eq", "/search")), rec("shop.example", "GET", "/search", "192.0.2.1", ""), true, ""},
		"eq after normalising":     {exc("hosts", []int64{1}, c("http.path_normalized", "eq", "/search")), rec("shop.example", "GET", "/a/../search;x", "192.0.2.1", ""), true, ApproxRawPath},
		"other host":               {exc("hosts", []int64{1}, c("http.path_normalized", "eq", "/search")), rec("api.example", "GET", "/search", "192.0.2.1", ""), false, ""},
		"all hosts":                {exc("all", nil, c("http.path_normalized", "eq", "/search")), rec("api.example", "GET", "/search", "192.0.2.1", ""), true, ""},
		"not a proxy host":         {exc("all", nil, c("http.path_normalized", "eq", "/search")), rec("redirect.example", "GET", "/search", "192.0.2.1", ""), false, ""},
		"under":                    {exc("hosts", []int64{1}, c("http.path_normalized", "under", "/api")), rec("shop.example", "GET", "/api/x", "192.0.2.1", ""), true, ""},
		"under, not a prefix":      {exc("hosts", []int64{1}, c("http.path_normalized", "under", "/api")), rec("shop.example", "GET", "/apix", "192.0.2.1", ""), false, ""},
		"matches":                  {exc("hosts", []int64{1}, c("http.path_normalized", "matches", `^/item/[^/]+/edit$`)), rec("shop.example", "GET", "/item/42/edit", "192.0.2.1", ""), true, ""},
		"method":                   {exc("hosts", []int64{1}, c("http.method", "in", "POST")), rec("shop.example", "GET", "/", "192.0.2.1", ""), false, ""},
		"address":                  {exc("hosts", []int64{1}, c("ip.src", "in", "192.0.2.0/24")), rec("shop.example", "GET", "/", "192.0.2.9", ""), true, ""},
		"mapped address":           {exc("hosts", []int64{1}, c("ip.src", "in", "192.0.2.9")), rec("shop.example", "GET", "/", "::ffff:192.0.2.9", ""), true, ""},
		"address not in":           {exc("hosts", []int64{1}, c("ip.src", "not_in", "192.0.2.0/24")), rec("shop.example", "GET", "/", "192.0.2.9", ""), false, ""},
		"address list":             {exc("hosts", []int64{1}, c("ip.src", "in", "list:7")), rec("shop.example", "GET", "/", "198.51.100.3", ""), true, ""},
		"IPv6 network":             {exc("hosts", []int64{1}, c("ip.src", "in", "2001:db8::/32")), rec("shop.example", "GET", "/", "2001:db8::1", ""), true, ""},
		"masked address":           {exc("hosts", []int64{1}, c("ip.src", "in", "192.0.2.0/24")), rec("shop.example", "GET", "/", "192.0.2.x", ""), false, ""},
		"country":                  {exc("hosts", []int64{1}, c("ip.country", "in", "KR")), rec("shop.example", "GET", "/", "192.0.2.1", "KR"), true, ""},
		"other country":            {exc("hosts", []int64{1}, c("ip.country", "in", "KR")), rec("shop.example", "GET", "/", "192.0.2.1", "DE"), false, ""},
		"country unknown":          {exc("hosts", []int64{1}, c("ip.country", "in", "KR")), rec("shop.example", "GET", "/", "192.0.2.1", ""), true, ApproxCountry},
		"host name, first domain":  {exc("hosts", []int64{2}, c("http.host", "eq", "api.example")), rec("api.example", "GET", "/", "192.0.2.1", ""), true, ""},
		"host name, second domain": {exc("hosts", []int64{1}, c("http.host", "eq", "www.shop.example")), rec("shop.example", "GET", "/", "192.0.2.1", ""), true, ApproxHostName},
		"host name, not the host":  {exc("hosts", []int64{1}, c("http.host", "eq", "api.example")), rec("shop.example", "GET", "/", "192.0.2.1", ""), false, ""},
		"header":                   {exc("hosts", []int64{1}, store.Condition{Field: "http.header", Name: "X-Token", Operator: "exists"}), rec("shop.example", "GET", "/", "192.0.2.1", ""), true, ApproxHeader},
		"cut path":                 {exc("hosts", []int64{1}, c("http.path_normalized", "under", "/a")), rec("shop.example", "GET", "/a/"+strings.Repeat("x", 198), "192.0.2.1", ""), true, ApproxPathCut},
	} {
		m, err := Compile(tc.e, testHosts, lists)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		approx := map[string]bool{}
		if got := m.Match(tc.r, approx); got != tc.want {
			t.Errorf("%s: Match = %v", name, got)
		}
		if tc.approx != "" && !approx[tc.approx] || tc.approx == "" && len(approx) > 0 {
			t.Errorf("%s: approximations %v, want %q", name, approx, tc.approx)
		}
	}
	// OR groups: either holds
	e := &store.SecurityException{Scope: "hosts", HostIDs: []int64{1}, Match: store.Expression{Groups: [][]store.Condition{
		{c("http.path_normalized", "eq", "/a")}, {c("http.path_normalized", "eq", "/b")},
	}}}
	m, err := Compile(e, testHosts, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Match(rec("shop.example", "GET", "/b", "192.0.2.1", ""), map[string]bool{}) || m.Match(rec("shop.example", "GET", "/c", "192.0.2.1", ""), map[string]bool{}) {
		t.Error("OR groups")
	}
	// lists and patterns that cannot be used are errors, not empty conditions
	if _, err := Compile(exc("hosts", []int64{1}, c("ip.src", "in", "list:8")), testHosts, lists); err == nil {
		t.Error("missing list accepted")
	}
	if _, err := Compile(exc("hosts", []int64{1}, c("ip.src", "in", "list:7")), testHosts, nil); err == nil {
		t.Error("list without a reader accepted")
	}
	if _, err := Compile(exc("hosts", []int64{1}, c("http.path_normalized", "matches", "(")), testHosts, nil); err == nil {
		t.Error("invalid pattern accepted")
	}
	if _, err := Compile(exc("hosts", []int64{1}, c("ip.src", "in", "nonsense")), testHosts, nil); err == nil {
		t.Error("invalid address accepted")
	}
}
