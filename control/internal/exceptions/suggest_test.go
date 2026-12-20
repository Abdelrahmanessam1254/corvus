package exceptions

import (
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"corvus/control/internal/traffic"
	"corvus/control/internal/validate"
)

const rid = "0123456789abcdef0123456789abcdef"

func line(mod func(*traffic.LogLine)) *traffic.LogLine {
	l := &traffic.LogLine{TS: 1766200000.5, Host: "shop.example", Method: "GET", Path: "/search", Status: 403, IP: "203.0.113.7",
		Exploit: "sqli", RID: rid, Why: "exploits:sqli"}
	if mod != nil {
		mod(l)
	}
	return l
}

var now = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

func TestSuggestDefault(t *testing.T) {
	s, err := Suggest(line(nil), testHosts, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.Detection != "exploits:sqli" || s.Category != "cat:sqli" || s.HostID != 1 || s.Path != "/search" || s.Method != "GET" ||
		s.Client != "203.0.113.7" || s.Network != "203.0.113.0/24" || s.Pattern != "" || s.Ref != rid || len(s.Warnings) != 0 {
		t.Fatalf("%+v", s)
	}
	if !s.ReviewAt.Equal(now.Add(90 * 24 * time.Hour)) {
		t.Errorf("review %v", s.ReviewAt)
	}
	e := s.Exception(Choices{})
	if e.Scope != "hosts" || len(e.HostIDs) != 1 || e.HostIDs[0] != 1 || len(e.Skips) != 1 || e.Skips[0] != "exploits:sqli" {
		t.Errorf("%+v", e)
	}
	g := e.Match.Groups
	if len(g) != 1 || len(g[0]) != 2 || g[0][0].Field != "http.path_normalized" || g[0][0].Operator != "eq" || g[0][0].Value[0] != "/search" ||
		g[0][1].Field != "http.method" || g[0][1].Value[0] != "GET" {
		t.Errorf("%+v", g)
	}
	if string(e.Origin) != `{"kind":"suggest","ref":"`+rid+`"}` {
		t.Errorf("origin %s", e.Origin)
	}
	// with a reason, the suggestion passes the validation of POST /api/security-exceptions
	for _, ch := range []Choices{{}, {Category: true}, {AnyVerb: true}, {Client: "ip"}, {Client: "net"}} {
		e := s.Exception(ch)
		e.Reason = "search terms"
		if err := validate.SecurityException(&e, nil, now, nil, func(int64) bool { return true }); err != nil {
			t.Errorf("%+v: %v", ch, err)
		}
	}
	if e := s.Exception(Choices{Category: true}); e.Skips[0] != "cat:sqli" {
		t.Errorf("category %v", e.Skips)
	}
	if e := s.Exception(Choices{Client: "net"}); e.Match.Groups[0][2].Value[0] != "203.0.113.0/24" {
		t.Errorf("network %+v", e.Match.Groups[0])
	}
	if e := s.Exception(Choices{AnyVerb: true}); len(e.Match.Groups[0]) != 1 {
		t.Errorf("any verb %+v", e.Match.Groups[0])
	}
	// no pattern to offer: the exact path stays
	if e := s.Exception(Choices{Pattern: true}); e.Match.Groups[0][0].Operator != "eq" {
		t.Errorf("pattern without one %+v", e.Match.Groups[0])
	}
}

func TestSuggestShapes(t *testing.T) {
	for name, tc := range map[string]struct {
		mod             func(*traffic.LogLine)
		det, where, cat string
		warn            string
	}{
		"header signature": {func(l *traffic.LogLine) {
			l.Exploit, l.Why, l.Body = "", "body:php-object@header", "header:php-object:block"
		}, "body:php-object", "header", "cat:deser", ""},
		"body signature":         {func(l *traffic.LogLine) { l.Exploit, l.Why = "", "body:log4shell@body" }, "body:log4shell", "body", "cat:rce", ""},
		"decoded":                {func(l *traffic.LogLine) { l.Why = "exploits:xss@decoded" }, "exploits:xss", "decoded", "cat:xss", ""},
		"too large":              {func(l *traffic.LogLine) { l.Exploit, l.Why, l.Status = "", "body:too_large", 413 }, "body:too_large", "", "", "body_off"},
		"encoded":                {func(l *traffic.LogLine) { l.Exploit, l.Why = "", "body:encoded" }, "body:encoded", "", "", "body_off"},
		"legacy exploit":         {func(l *traffic.LogLine) { l.Why = "" }, "exploits:sqli", "", "cat:sqli", ""},
		"legacy header":          {func(l *traffic.LogLine) { l.Exploit, l.Why, l.Body = "", "", "header:java-deser:block" }, "body:java-deser", "header", "cat:deser", ""},
		"legacy body":            {func(l *traffic.LogLine) { l.Exploit, l.Why, l.Body = "", "", "php-object:block" }, "body:php-object", "", "cat:deser", ""},
		"legacy too large":       {func(l *traffic.LogLine) { l.Exploit, l.Why, l.Body, l.Status = "", "", "too-large:block", 413 }, "body:too_large", "", "", "body_off"},
		"legacy, log rule":       {func(l *traffic.LogLine) { l.Why, l.SecRule = "", "4:log" }, "exploits:sqli", "", "cat:sqli", ""},
		"newer bundle signature": {func(l *traffic.LogLine) { l.Exploit, l.Why = "", "body:new-sig@body" }, "body:new-sig", "body", "cat:other", ""},
	} {
		s, err := Suggest(line(tc.mod), testHosts, nil, now)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if s.Detection != tc.det || s.Where != tc.where || s.Category != tc.cat || strings.Join(s.Warnings, ",") != tc.warn {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

func TestNotSuggestable(t *testing.T) {
	for name, tc := range map[string]struct {
		mod    func(*traffic.LogLine)
		reason string
	}{
		"passed":                  {func(l *traffic.LogLine) { l.Status, l.Exploit, l.Why = 200, "", "" }, ReasonPassed},
		"log-only detection":      {func(l *traffic.LogLine) { l.Status, l.Why = 200, "" }, ReasonPassed},
		"backend":                 {func(l *traffic.LogLine) { l.Status, l.Exploit, l.Why = 403, "", "" }, ReasonBackend},
		"backend, pattern logged": {func(l *traffic.LogLine) { l.Why = traffic.WhyNone }, ReasonBackend},
		"excepted":                {func(l *traffic.LogLine) { l.Status, l.Exploit, l.Why, l.EXC = 200, "", "", ":64>exploits:sqli" }, ReasonExcepted},
		"ban":                     {func(l *traffic.LogLine) { l.Why = "ban" }, ReasonBan},
		"legacy ban":              {func(l *traffic.LogLine) { l.Why, l.Ban = "", "1" }, ReasonBan},
		"block rule":              {func(l *traffic.LogLine) { l.Why = "rule:7" }, ReasonRule},
		"legacy block rule":       {func(l *traffic.LogLine) { l.Why, l.SecRule = "", "7:block" }, ReasonRule},
		"challenge rule":          {func(l *traffic.LogLine) { l.Why = "challenge@rule:5" }, ReasonRule},
		"legacy challenge rule":   {func(l *traffic.LogLine) { l.Why, l.SecRule, l.Exploit = "", "5:challenge", "" }, ReasonRule},
		"under attack":            {func(l *traffic.LogLine) { l.Why = "challenge@under_attack" }, ReasonFeature},
		"legacy under attack":     {func(l *traffic.LogLine) { l.Why, l.SecRule, l.Exploit = "", "ua:challenge", "" }, ReasonFeature},
		"retry":                   {func(l *traffic.LogLine) { l.Why = "under_attack@retry" }, ReasonFeature},
		"fake bot":                {func(l *traffic.LogLine) { l.Why = "bot" }, ReasonFeature},
		"fake bot challenge":      {func(l *traffic.LogLine) { l.Why = "challenge@bot" }, ReasonFeature},
		"rate limit":              {func(l *traffic.LogLine) { l.Why, l.Exploit, l.RL, l.Status = "", "", "REJECTED", 429 }, ReasonFeature},
		"access queue":            {func(l *traffic.LogLine) { l.Why, l.Exploit, l.WR, l.Status = "", "", "queue", 429 }, ReasonFeature},
		"budget":                  {func(l *traffic.LogLine) { l.Why = "budget" }, ReasonBudget},
		"legacy budget":           {func(l *traffic.LogLine) { l.Why, l.Exploit, l.Status = "", "", 429 }, ReasonBudget},
		"login":                   {func(l *traffic.LogLine) { l.Why = "login" }, ReasonLogin},
		"legacy login":            {func(l *traffic.LogLine) { l.Why, l.Exploit, l.SecRule, l.Status = "", "", "login:required", 302 }, ReasonLogin},
		"evasion":                 {func(l *traffic.LogLine) { l.Why = "body:regex-error" }, ReasonEvasion},
		"multipart anomaly":       {func(l *traffic.LogLine) { l.Why = "body:multipart-anomaly" }, ReasonEvasion},
		"unknown check":           {func(l *traffic.LogLine) { l.Why = "det:sqli-body" }, ReasonUnknown},
		"root":                    {func(l *traffic.LogLine) { l.Path = "/" }, ReasonRoot},
		"root after normalising":  {func(l *traffic.LogLine) { l.Path = "/a/.." }, ReasonRoot},
		"no host":                 {func(l *traffic.LogLine) { l.Host = "gone.example" }, ReasonHost},
		"not UTF-8":               {func(l *traffic.LogLine) { l.Path = "/a\xff" }, ReasonPath},
		"too long":                {func(l *traffic.LogLine) { l.Path = "/" + strings.Repeat("a", 1100) }, ReasonPath},
		// cut when it was logged: the exact path would never match the request again
		"cut when logged": {func(l *traffic.LogLine) { l.Path = "/api/v1/reports/" + strings.Repeat("a", traffic.MaxPath-16) }, ReasonPath},
	} {
		_, err := Suggest(line(tc.mod), testHosts, nil, now)
		ns, ok := IsNotSuggestable(err)
		if !ok || ns.Reason != tc.reason {
			t.Errorf("%s: %v, want %s", name, err, tc.reason)
		}
	}
}

func TestIDLike(t *testing.T) {
	for seg, want := range map[string]bool{
		"42": true, "2024": true, "0": true,
		"3f2504e0-4f89-11d3-9a0c-0305e82c3301": true,
		"deadbeef12":                           true, "a1b2c3d4": true,
		"deadbeef":                           false, // hex letters only: a word
		"a1b2c3":                             false, // too short
		"v2":                                 false,
		"abc":                                false,
		"search":                             false,
		"dGhpcyBpcyBhIHRva2VuMQ":             true,
		"this-is-a-long-slug-without-digits": false,
		"":                                   false, "release-2024": false,
	} {
		if got := IDLike(seg); got != want {
			t.Errorf("IDLike(%q) = %v", seg, got)
		}
	}
}

func TestPathPattern(t *testing.T) {
	for path, want := range map[string]string{
		"/search":       "",
		"/item/42/edit": `^/item/[^/]+/edit$`,
		"/u/3f2504e0-4f89-11d3-9a0c-0305e82c3301/": `^/u/[^/]+/$`,
		"/a.b+c/42":                           `^/a\.b\+c/[^/]+$`,
		"/(x)/[y]/7":                          `^/\(x\)/\[y\]/[^/]+$`,
		"/v2/orders/1001/items/2002":          `^/v2/orders/[^/]+/items/[^/]+$`,
		"/" + strings.Repeat("a", 600) + "/1": "",
	} {
		got := PathPattern(path)
		if got != want {
			t.Errorf("PathPattern(%q) = %q, want %q", path, got, want)
			continue
		}
		if got == "" {
			continue
		}
		re := regexp.MustCompile(got)
		if !re.MatchString(path) {
			t.Errorf("%s does not match %q", got, path)
		}
		if len(got) > 512 {
			t.Errorf("too long")
		}
	}
	// the suggestion offers it, and the exception uses it
	s, err := Suggest(line(func(l *traffic.LogLine) { l.Path = "/item/42/edit" }), testHosts, nil, now)
	if err != nil || s.Pattern != `^/item/[^/]+/edit$` {
		t.Fatalf("%v %+v", err, s)
	}
	e := s.Exception(Choices{Pattern: true})
	if g := e.Match.Groups[0][0]; g.Operator != "matches" || g.Value[0] != s.Pattern {
		t.Errorf("%+v", g)
	}
	e.Reason = "ids"
	if err := validate.SecurityException(&e, nil, now, nil, nil); err != nil {
		t.Error(err)
	}
}

// Networks are never wider than /24 (IPv4) or /48 (IPv6); an IPv4-mapped address is
// suggested as IPv4; a masked address gets no client choice.
func TestSuggestClient(t *testing.T) {
	for ip, want := range map[string][2]string{
		"203.0.113.7":        {"203.0.113.7", "203.0.113.0/24"},
		"::ffff:203.0.113.7": {"203.0.113.7", "203.0.113.0/24"},
		"2001:db8:1:2::5":    {"2001:db8:1:2::5", "2001:db8:1::/48"},
		"203.0.113.x":        {"", ""},
		// masked (traffic.MaskIP): IPv4 keeps a.b.c.0 (the API hides it), IPv6 is its /48
		"203.0.113.0":            {"203.0.113.0", "203.0.113.0/24"},
		"2001:db8:1::/48":        {"", "2001:db8:1::/48"},
		"2001:db8:1:2::/64":      {"", "2001:db8:1::/48"},
		"2001:db8::/32":          {"", ""},
		"203.0.113.0/24":         {"", "203.0.113.0/24"},
		"203.0.0.0/16":           {"", ""},
		"::ffff:203.0.113.0/120": {"", "203.0.113.0/24"},
		"::ffff:203.0.0.0/112":   {"", ""},
		"":                       {"", ""},
	} {
		s, err := Suggest(line(func(l *traffic.LogLine) { l.IP = ip }), testHosts, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		if s.Client != want[0] || s.Network != want[1] {
			t.Errorf("%s: %q %q", ip, s.Client, s.Network)
		}
		if s.Network != "" {
			p := netip.MustParsePrefix(s.Network)
			if (p.Addr().Is4() && p.Bits() < 24) || (p.Addr().Is6() && p.Bits() < 48) {
				t.Errorf("%s: network %s too wide", ip, s.Network)
			}
		}
		e := s.Exception(Choices{Client: "net"})
		if s.Network == "" && len(e.Match.Groups[0]) != 2 {
			t.Errorf("%s: client condition without an address", ip)
		}
	}
}

// The path of a request at the length the log cuts it to (or one byte under it) is
// suggested only when it was logged whole.
func TestSuggestPathCut(t *testing.T) {
	under := "/" + strings.Repeat("a", traffic.MaxPath-2)
	s, err := Suggest(line(func(l *traffic.LogLine) { l.Path = under }), testHosts, nil, now)
	if err != nil || s.Path != under {
		t.Fatalf("%v %+v", err, s)
	}
	// a stored record is cut at traffic.MaxPath bytes by the collector
	c := traffic.New()
	r := &traffic.Record{H: "shop.example", M: "GET", U: "/" + strings.Repeat("a", 300), S: 403, IP: "203.0.113.7", X: "sqli", WHY: "exploits:sqli", RID: rid}
	c.Add(r)
	l := r.Line()
	if _, err := Suggest(&l, testHosts, nil, now); err == nil {
		t.Fatal("a cut path was suggested")
	} else if ns, ok := IsNotSuggestable(err); !ok || ns.Reason != ReasonPath {
		t.Fatal(err)
	}
}

// The wider category of a signature is the one cat:<category> stands for at the gateway:
// the active bundle's category, none when the bundle does not list the signature.
func TestSuggestBundleCategory(t *testing.T) {
	body := func(sig string) func(*traffic.LogLine) {
		return func(l *traffic.LogLine) { l.Exploit, l.Why = "", "body:"+sig+"@body" }
	}
	cats := map[string]string{"spring4shell": "rce", "log4shell": "other", "php-object": "deser"}
	for sig, want := range map[string]string{"spring4shell": "cat:rce", "log4shell": "cat:other", "gone": ""} {
		s, err := Suggest(line(body(sig)), testHosts, cats, now)
		if err != nil {
			t.Fatal(err)
		}
		if s.Category != want {
			t.Errorf("%s: %q, want %q", sig, s.Category, want)
		}
	}
	// exploit categories do not depend on the bundle
	if s, err := Suggest(line(nil), testHosts, cats, now); err != nil || s.Category != "cat:sqli" {
		t.Errorf("%v %+v", err, s)
	}
}

func TestSuggestName(t *testing.T) {
	long := "/" + strings.Repeat("ü", 90) // 181 bytes: logged whole, too long for a name
	s, err := Suggest(line(func(l *traffic.LogLine) { l.Path = long }), testHosts, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Name) > 128 || !utf8.ValidString(s.Name) || !strings.HasSuffix(s.Name, ": exploits:sqli") || !strings.HasPrefix(s.Name, "GET /ü") {
		t.Errorf("%d %q", len(s.Name), s.Name)
	}
	if !validate.DisplayName(s.Name, 128) {
		t.Errorf("name refused: %q", s.Name)
	}
	s, _ = Suggest(line(nil), testHosts, nil, now)
	if s.Name != "GET /search: exploits:sqli" {
		t.Errorf("%q", s.Name)
	}
}
