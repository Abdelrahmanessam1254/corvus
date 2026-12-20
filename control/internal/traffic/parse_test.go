package traffic

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// nginxEscape mimics nginx's escape=json (ngx_escape_json).
func nginxEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c == '\b':
			b.WriteString(`\b`)
		case c == '\f':
			b.WriteString(`\f`)
		case c < 0x20:
			fmt.Fprintf(&b, `\u%04x`, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// tsvLine renders a record as nginx would with log_format corvus_log.
func tsvLine(r *Record) string {
	f := []string{"c1", strconv.FormatFloat(r.T, 'f', 3, 64), r.H, r.M, strconv.Itoa(r.S), strconv.FormatInt(r.B, 10),
		strconv.FormatFloat(r.RT, 'f', 3, 64), r.IP, r.WR, r.X, r.RL, r.R, r.CC, r.BD, r.BN, r.U, r.UA}
	for i := 2; i < len(f); i++ {
		if i != 4 && i != 5 && i != 6 {
			f[i] = nginxEscape(f[i])
		}
	}
	return strings.Join(f, "\t")
}

func TestParseDatagram(t *testing.T) {
	want := Record{T: 1762243516.123, H: "shop.example.com", M: "GET", U: "/a\"b\\c\td", S: 403, B: 1234, RT: 0.012,
		IP: "203.0.113.9", WR: "-", X: "sqli", RL: "REJECTED_DRY_RUN", R: "7:block", CC: "KR", BD: "sig:log", BN: "1",
		UA: "Mozilla/5.0 \x01 ünïcode"}
	line := tsvLine(&want)
	json := `{"t":1762243516.123,"h":"shop.example.com","m":"GET","u":"/a\"b\\c\td","s":403,"b":1234,"rt":0.012,"ip":"203.0.113.9","wr":"-","x":"sqli","rl":"REJECTED_DRY_RUN","r":"7:block","cc":"KR","bd":"sig:log","bn":"1","ua":"Mozilla/5.0 \u0001 ünïcode"}`
	for name, msg := range map[string]string{
		"syslog":      "<190>Nov  4 08:05:16 corvus: " + line,
		"syslog-json": "<190>Nov  4 08:05:16 corvus: " + json,
		"bare":        line,
		"batch":       line + "\n" + line + "\n",
	} {
		var got []Record
		bad := parseDatagram([]byte(msg), func(r *Record) { got = append(got, *r) })
		n := 1
		if name == "batch" {
			n = 2
		}
		if bad != 0 || len(got) != n {
			t.Fatalf("%s: %d records, %d bad", name, len(got), bad)
		}
		for _, g := range got {
			if g != want {
				t.Errorf("%s:\n got %+v\nwant %+v", name, g, want)
			}
		}
	}
	// empty numeric fields ($body_bytes_sent, $request_time can be empty for some requests)
	var r Record
	if !parseRecord([]byte("c1\t1.5\th\tGET\t400\t\t\t1.2.3.4\t-\t\t\t\t\t\t\t/\t"), &r) || r.S != 400 || r.B != 0 || r.IP != "1.2.3.4" || r.U != "/" {
		t.Errorf("empty fields: %+v", r)
	}
	for _, bad := range []string{"garbage", "c1\t1\th", "c1\tx\th\tGET\t/\t200\t0\t0\tip\t\t\t\t\t\t\t\t\tua", "<190>corvus: {not json"} {
		if parseDatagram([]byte(bad), func(*Record) { t.Errorf("parsed %q", bad) }) != 1 {
			t.Errorf("%q not counted as bad", bad)
		}
	}
}

// Records as corvus/accesslog.lua writes them (the same lines as in
// gateway/test/accesslog_test.lua; "|" stands for a tab).
func TestParseLuaRecord(t *testing.T) {
	msg := strings.ReplaceAll(`c1|1762243516.123|shop.example.com|GET|403|1234|0.012|203.0.113.9|queue|`+
		`sqli|REJECTED_DRY_RUN|7:block|KR|sig:log|1|/a\"b\\c\td|Mozilla/5.0 \u0001 ünïcode||||`+"\n"+
		`c1|1762243516.123|h|GET|200|0|0|1.1.1.1|-|||||||/|||||`+"\n"+
		`c1|1|h|GET|200|0|0|1.1.1.1|-|||||||/p|UA|https://www.google.com|ig||fall\"x\t||`+"\n"+
		`c1|1|h|GET|403|0|0|1.1.1.1|-|||||||/p||||||0123456789abcdef0123456789abcdef|ac:12>autoban;r3>challenge|f:googlebot`+"\n", "|", "\t")
	want := []Record{
		{T: 1762243516.123, H: "shop.example.com", M: "GET", U: "/a\"b\\c\td", S: 403, B: 1234, RT: 0.012, IP: "203.0.113.9",
			WR: "queue", X: "sqli", RL: "REJECTED_DRY_RUN", R: "7:block", CC: "KR", BD: "sig:log", BN: "1", UA: "Mozilla/5.0 \x01 ünïcode"},
		{T: 1762243516.123, H: "h", M: "GET", U: "/", S: 200, IP: "1.1.1.1", WR: "-"},
		{T: 1, H: "h", M: "GET", U: "/p", S: 200, IP: "1.1.1.1", WR: "-", UA: "UA", RF: "https://www.google.com", US: "ig", UC: "fall\"x\t"},
		{T: 1, H: "h", M: "GET", U: "/p", S: 403, IP: "1.1.1.1", WR: "-", RID: "0123456789abcdef0123456789abcdef", EXC: "ac:12>autoban;r3>challenge", BOT: "f:googlebot"},
	}
	var got []Record
	if bad := parseDatagram([]byte(msg), func(r *Record) { got = append(got, *r) }); bad != 0 || len(got) != len(want) {
		t.Fatalf("%d records, %d bad", len(got), bad)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("record %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
}

func FuzzParseTSV(f *testing.F) {
	f.Add("shop.example.com", "/path?x", "Mozilla/5.0", "7:block", 200)
	f.Add("h", "\"\\\t\n\x00\x7f\xff", "\xc3\x28", "", 999)
	f.Fuzz(func(t *testing.T, host, uri, ua, rule string, status int) {
		if status < 0 {
			status = -status
		}
		in := Record{T: 1.5, H: host, M: "GET", U: uri, S: status, B: 7, RT: 0.25, IP: "1.2.3.4", WR: "-", R: rule, UA: ua}
		var out Record
		if !parseRecord([]byte(tsvLine(&in)), &out) {
			t.Fatalf("not parsed: %q", tsvLine(&in))
		}
		valid := func(s string) string { return string(bytes.ToValidUTF8([]byte(s), []byte("\uFFFD"))) }
		in.H, in.U, in.UA, in.R = valid(in.H), valid(in.U), valid(in.UA), valid(in.R)
		if out != in {
			t.Fatalf("round trip:\n got %+v\nwant %+v", out, in)
		}
	})
}

var benchLine = []byte("<190>Nov  4 08:05:16 corvus: c1\t1762243516.123\tbench-plain.test\tGET\t200\t3\t0.001\t127.0.0.1\t-\t\t\t\t\t\t\t/\twrk/4.2.0 (Linux) some longer user agent string Mozilla/5.0")
var benchJSON = []byte(`<190>Nov  4 08:05:16 corvus: {"t":1762243516.123,"h":"bench-plain.test","m":"GET","u":"/","s":200,"b":3,"rt":0.001,"ip":"127.0.0.1","wr":"-","x":"","rl":"","r":"","cc":"","bd":"","bn":"","ua":"wrk/4.2.0 (Linux) some longer user agent string Mozilla/5.0"}`)

func BenchmarkParse(b *testing.B) {
	for name, msg := range map[string][]byte{"tsv": benchLine, "json": benchJSON} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				parseDatagram(msg, func(*Record) {})
			}
		})
	}
}

func BenchmarkIngest(b *testing.B) {
	c := New()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		c.Ingest(benchLine)
	}
}

// A syslog datagram longer than the receive buffer arrives cut short. When the cut falls
// into the trailing User-Agent, referrer or UTM fields, the request is still recorded
// with what arrived, so an oversized query or header cannot hide it.
func TestParseTruncatedDatagram(t *testing.T) {
	const bufSize = 64 << 10 // Listen's receive buffer
	head := "<190>Nov 19 08:05:16 corvus: c1\t1762243516.5\t_\tGET\t404\t0\t0.001\t203.0.113.9\t-\t\t\t\t\t\t\t/admin\t"
	for name, rest := range map[string]string{
		"utm":           "UA\thttps://evil.example\t" + strings.Repeat("\\u0001", bufSize) + "\tm\tc",
		"user-agent":    strings.Repeat("A", bufSize) + "\t\t\t\t",
		"mid-escape":    strings.Repeat("a", bufSize-len(head)-3) + "\\u0001",
		"mid-character": strings.Repeat("a", bufSize-len(head)-1) + "한",
	} {
		msg := []byte(head + rest)
		if len(msg) > bufSize {
			msg = msg[:bufSize]
		}
		var got []Record
		if bad := parseDatagram(msg, func(r *Record) { got = append(got, *r) }); bad != 0 || len(got) != 1 {
			t.Fatalf("%s: %d records, %d bad", name, len(got), bad)
		}
		r := got[0]
		if r.S != 404 || r.U != "/admin" || r.IP != "203.0.113.9" || r.H != "_" {
			t.Errorf("%s: %+v", name, r)
		}
		if name == "utm" && (r.UA != "UA" || r.RF != "https://evil.example" || r.US == "" || r.UM != "" || r.UC != "") {
			t.Errorf("utm: UA %q RF %q UM %q UC %q", r.UA, r.RF, r.UM, r.UC)
		}
		if name == "user-agent" && (!strings.HasPrefix(r.UA, "AAAA") || r.RF != "" || r.US != "") {
			t.Errorf("user-agent: RF %q US %q", r.RF, r.US)
		}
		if !utf8.ValidString(r.UA) {
			t.Errorf("%s: invalid UTF-8 in the User-Agent", name)
		}
	}
	// the fields up to the path are still required
	for _, cut := range []string{"<190>Nov 19 08:05:16 corvus: c1\t1762243516.5\t_\tGET\t404\t0\t0.001\t203.0.113.9\t-\t\t\t\t\t\t",
		"c1\t1762243516.5\t_\tGET\t4"} {
		if parseDatagram([]byte(cut), func(*Record) { t.Errorf("parsed %q", cut) }) != 1 {
			t.Errorf("%q not counted as bad", cut)
		}
	}
}

// Fields appended after utm_campaign (registry in parse.go) are read into their own
// fields, and fields this version does not know are dropped: they never leak into the
// last known field. A record of an older configuration still parses.
func TestParseAppendedFields(t *testing.T) {
	const rid = "0123456789abcdef0123456789abcdef"
	base := "c1\t1.5\th\tGET\t403\t0\t0\t1.2.3.4\t-\tsqli\t\t\t\t\t\t/s\tUA\t\tsrc\tmed\tcamp"
	for name, tc := range map[string]struct {
		line         string
		uc, rid, exc string
	}{
		"1.10.17 (21 fields)": {base, "camp", "", ""},
		"1.11.0 (23 fields)":  {base + "\t" + rid + "\ta:12>autoban", "camp", rid, "a:12>autoban"},
		"newer (26 fields)":   {base + "\t" + rid + "\tc:r4>challenge\tbot\tdet:1\tmore", "camp", rid, "c:r4>challenge"},
		"no request id":       {base + "\t\t", "camp", "", ""},
		"invalid request id":  {base + "\tNOT-HEX-0123456789abcdef01234567\t", "camp", "", ""},
		"short request id":    {base + "\tabc\t", "camp", "", ""},
		"trailing CR":         {base + "\t" + rid + "\tw:\r", "camp", rid, "w:"},
	} {
		var r Record
		if !parseRecord([]byte(tc.line), &r) {
			t.Fatalf("%s: not parsed", name)
		}
		if r.UC != tc.uc || r.RID != tc.rid || r.EXC != tc.exc || r.X != "sqli" || r.S != 403 {
			t.Errorf("%s: UC %q RID %q EXC %q (%+v)", name, r.UC, r.RID, r.EXC, r)
		}
	}
}

// The registry of appended fields is the same in the nginx log format, the Lua access log
// and this parser.
func TestLogFieldRegistry(t *testing.T) {
	tmpl, err := os.ReadFile("../compiler/templates/nginx.conf.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	lua, err := os.ReadFile("../../../gateway/lua/corvus/accesslog.lua")
	if err != nil {
		t.Fatal(err)
	}
	// $corvus_why (#4) can hold client-chosen names in later versions: log_format reads it
	// through a bounded map, and the Lua access log escapes it after $corvus_log_ext (the
	// unescaped map ends with #3)
	if LogFieldRegistry[3] != "$corvus_why" {
		t.Fatalf("registry #4 = %s", LogFieldRegistry[3])
	}
	format := slices.Clone(LogFieldRegistry)
	format[3] = "$corvus_log_why"
	reg := strings.Join(format, `\t`)
	if !strings.Contains(string(tmpl), `$corvus_log_uc\t`+reg+`';`) {
		t.Errorf("log_format corvus_log does not end with $corvus_log_uc and the registry %s", reg)
	}
	if !strings.Contains(string(tmpl), `map $corvus_why $corvus_log_why { "~(?s)^(.{0,`+strconv.Itoa(MaxWhy)+`})" $1; }`) {
		t.Errorf("$corvus_log_why is not $corvus_why cut to %d bytes", MaxWhy)
	}
	ext := strings.Join(LogFieldRegistry[:3], `\t`)
	if !strings.Contains(string(tmpl), `map $request_method $corvus_log_ext {`+"\n        default \""+ext+`";`) {
		t.Errorf("$corvus_log_ext is not the registry up to #3 %s", ext)
	}
	if !strings.Contains(string(lua), "    .. src\n    .. \"\\t\"\n    .. (var.corvus_log_ext or \"\\t\\t\")\n    .. \"\\t\"\n    .. esc(var.corvus_why, MAX_WHY)\n    .. \"\\n\"") {
		t.Error("accesslog.lua does not end a record with $corvus_log_ext and the escaped $corvus_why")
	}
	if !strings.Contains(string(lua), "local MAX_WHY = "+strconv.Itoa(MaxWhy)+" ") {
		t.Errorf("accesslog.lua does not cut $corvus_why to %d bytes", MaxWhy)
	}
	if logFields != 21+len(LogFieldRegistry) {
		t.Errorf("logFields = %d, want %d", logFields, 21+len(LogFieldRegistry))
	}
	// every server that logs sets $corvus_exc and $corvus_bot
	for _, f := range []string{"nginx.conf.tmpl", "host.conf.tmpl", "redirect.conf.tmpl"} {
		src, err := os.ReadFile("../compiler/templates/" + f)
		if err != nil {
			t.Fatal(err)
		}
		n := strings.Count(string(src), `set $corvus_xskip "";`)
		if n == 0 || strings.Count(string(src), `set $corvus_exc "";`) != n || strings.Count(string(src), `set $corvus_bot "";`) != n ||
			strings.Count(string(src), `set $corvus_why "";`) != n {
			t.Errorf("%s: a server sets $corvus_xskip but not $corvus_exc, $corvus_bot and $corvus_why", f)
		}
	}
}

// The longest record the gateway can write stays below the 64 KiB read buffer, so the
// appended fields are never cut off: every client-chosen value is bounded (nginx maps and
// accesslog.lua), and nginx's escape=json expands a byte to at most six ("\u0001").
func TestMaxRecordLength(t *testing.T) {
	tmpl, err := os.ReadFile("../compiler/templates/nginx.conf.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	lua, err := os.ReadFile("../../../gateway/lua/corvus/accesslog.lua")
	if err != nil {
		t.Fatal(err)
	}
	bound := func(src []byte, re string) int {
		m := regexp.MustCompile(re).FindSubmatch(src)
		if m == nil {
			t.Fatalf("bound not found: %s", re)
		}
		n, _ := strconv.Atoi(string(m[1]))
		return n
	}
	uri := max(bound(tmpl, `map \$uri \$corvus_log_uri \{ "~\(\?s\)\^\(\.\{0,(\d+)\}\)"`), bound(lua, `MAX_URI, MAX_UA = (\d+), \d+`))
	ua := max(bound(tmpl, `map \$http_user_agent \$corvus_log_ua \{ "~\(\?s\)\^\(\.\{0,(\d+)\}\)"`), bound(lua, `MAX_URI, MAX_UA = \d+, (\d+)`))
	utm := max(bound(tmpl, `map \$arg_utm_campaign \$corvus_log_uc \{ "~\(\?s\)\^\(\.\{0,(\d+)\}\)"`), bound(lua, `MAX_REF, MAX_UTM = \d+, (\d+)`))
	ref := max(bound(lua, `MAX_REF, MAX_UTM = (\d+), \d+`), 32+3+200+64+6) // the $corvus_ref map: scheme, host, port
	why := max(bound(tmpl, `map \$corvus_why \$corvus_log_why \{ "~\(\?s\)\^\(\.\{0,(\d+)\}\)"`), bound(lua, `MAX_WHY = (\d+)`))
	const escape = 6
	client := (uri + ua + ref + 3*utm + why) * escape
	// Corvus-set fields: time, host name (253), method (validated, short), numbers,
	// address, decisions, rule tags; the request id and $corvus_exc (128 bytes of entries,
	// the flags, a count of the entries left out); $corvus_bot (a letter and a bot id).
	fixed := 32 + 253 + 32 + 8 + 20 + 20 + 64 + 32 + 64 + 32 + 64 + 8 + 128 + 8 + 32 + (5 + 1 + 128 + 8) + 30 + 64
	if total := client + fixed; total >= 64<<10 {
		t.Fatalf("a record can be %d bytes, above the 64 KiB read buffer", total)
	} else {
		t.Logf("longest record: %d bytes", total)
	}
}

// $corvus_bot (#3): the verdict and bot id; what follows "|" (ADR-011 M2) is ignored, and
// a value not in the form is dropped. Records without the field still parse.
func TestParseBotField(t *testing.T) {
	const rid = "0123456789abcdef0123456789abcdef"
	base := "c1\t1.5\th\tGET\t403\t0\t0\t66.249.66.1\t-\t\t\tbot:block\t\t\t\t/s\tGooglebot\t\t\t\t\t" + rid + "\t\t"
	for name, tc := range map[string]struct{ line, bot string }{
		"without the field":  {strings.TrimSuffix(base, "\t\t"), ""},
		"empty":              {base + "", ""},
		"verified":           {base + "v:googlebot", "v:googlebot"},
		"fake":               {base + "f:googlebot", "f:googlebot"},
		"unknown":            {base + "u:uptimerobot", "u:uptimerobot"},
		"pending":            {base + "p:bingbot", "p:bingbot"},
		"M2 score":           {base + "f:googlebot|s=12;sig=ua,asn", "f:googlebot"},
		"bad verdict letter": {base + "x:googlebot", ""},
		"bad id":             {base + "v:Google Bot", ""},
		"no id":              {base + "v:", ""},
		"too long":           {base + "v:" + strings.Repeat("a", 40), ""},
		"newer fields after": {base + "f:applebot\tdet:1", "f:applebot"},
	} {
		var r Record
		if !parseRecord([]byte(tc.line), &r) {
			t.Fatalf("%s: not parsed", name)
		}
		if r.BOT != tc.bot || r.RID != rid || r.R != "bot:block" {
			t.Errorf("%s: BOT %q RID %q R %q", name, r.BOT, r.RID, r.R)
		}
	}
}

// $corvus_why (#4): the deciding check, kept when it is in the gateway's form; records
// without it (1.11.0) and with fields after it (a newer gateway) still parse.
func TestParseWhyField(t *testing.T) {
	const rid = "0123456789abcdef0123456789abcdef"
	base := "c1\t1.5\th\tGET\t403\t0\t0\t1.2.3.4\t-\tsqli\t\t\t\t\t\t/s\tUA\t\t\t\t\t" + rid + "\t\t"
	for name, tc := range map[string]struct{ line, why string }{
		"1.11.0 (no field)":      {base, ""},
		"empty":                  {base + "\t", WhyNone}, // a 1.12.0 gateway that did not refuse: x was logged only
		"exploit":                {base + "\texploits:sqli", "exploits:sqli"},
		"with where":             {base + "\tbody:php-object@header", "body:php-object@header"},
		"newer field after":      {base + "\trule:7\tdet:x", "rule:7"},
		"escaped control":        {base + "\tban\\u0001", ""},
		"escaped quote":          {base + "\tx\\\"y", ""},
		"space":                  {base + "\tx y", ""},
		"markup":                 {base + "\t<script>", ""},
		"at the bound":           {base + "\t" + strings.Repeat("a", MaxWhy), strings.Repeat("a", MaxWhy)},
		"over the bound":         {base + "\t" + strings.Repeat("a", MaxWhy+1), ""},
		"non-ASCII":              {base + "\tbody:x@\u00e9", ""},
		"trailing CR":            {base + "\tlogin\r", "login"},
		"challenge under attack": {base + "\tchallenge@under_attack", "challenge@under_attack"},
	} {
		var r Record
		if !parseRecord([]byte(tc.line), &r) {
			t.Fatalf("%s: not parsed", name)
		}
		if r.WHY != tc.why || r.RID != rid || r.X != "sqli" {
			t.Errorf("%s: WHY %q RID %q", name, r.WHY, r.RID)
		}
		if l := r.Line(); l.Why != tc.why {
			t.Errorf("%s: line why %q", name, l.Why)
		}
	}
}

// An empty $corvus_why marks a logged-only attack pattern (WhyNone) only when the record
// has the field, names a pattern that was not exempt, and nothing else.
func TestParseWhyNone(t *testing.T) {
	head := "c1\t1.5\th\tGET\t403\t0\t0\t1.2.3.4\t-\t"
	tail := "\t\t\t\t\t\t/s\tUA\t\t\t\t\t" + strings.Repeat("a", 32) + "\t\t"
	for name, tc := range map[string]struct{ line, why string }{
		"1.11.0, attack pattern":      {head + "sqli" + tail, ""},
		"1.12.0, attack pattern only": {head + "sqli" + tail + "\t", WhyNone},
		"1.12.0, refused":             {head + "sqli" + tail + "\texploits:sqli", "exploits:sqli"},
		"1.12.0, exempt":              {head + "exempt:sqli" + tail + "\t", ""},
		"1.12.0, no pattern":          {head + tail + "\t", ""},
		"1.12.0, malformed":           {head + "sqli" + tail + "\tx y", ""},
	} {
		var r Record
		if !parseRecord([]byte(tc.line), &r) {
			t.Fatalf("%s: not parsed", name)
		}
		if r.WHY != tc.why {
			t.Errorf("%s: WHY %q, want %q", name, r.WHY, tc.why)
		}
	}
	// it survives the collector and history (JSON) lines
	c := New()
	c.Add(&Record{T: float64(time.Now().Unix()), H: "h", M: "GET", U: "/", S: 403, IP: "192.0.2.1", X: "sqli", WHY: WhyNone})
	if ls := c.Logs(LogQuery{Limit: 1}); len(ls) != 1 || ls[0].Why != WhyNone {
		t.Errorf("%+v", ls)
	}
}

// The deciding check is never counted: classify gives the same answer with and without it.
func TestClassifyIgnoresWhy(t *testing.T) {
	for _, r := range []Record{
		{S: 403, X: "sqli", WHY: "exploits:sqli"},
		{S: 403, BD: "php-object:block", WHY: "body:php-object@body"},
		{S: 403, R: "7:block", WHY: "rule:7"},
		{S: 403, BN: "1", WHY: "ban"},
		{S: 200, WHY: "exploits:sqli"},
	} {
		with := r
		without := r
		without.WHY = ""
		b1, k1 := classify(&with)
		b2, k2 := classify(&without)
		if b1 != b2 || !slices.Equal(k1, k2) {
			t.Errorf("%+v: %v %v / %v %v", r, b1, k1, b2, k2)
		}
	}
}

// JSON records (older format, history lines) pass through the same check.
func TestAddDropsMalformedWhy(t *testing.T) {
	c := New()
	now := float64(time.Now().Unix())
	c.Add(&Record{T: now, H: "h", M: "GET", U: "/", S: 403, IP: "192.0.2.1", WHY: "bad value"})
	c.Add(&Record{T: now, H: "h", M: "GET", U: "/", S: 403, IP: "192.0.2.1", WHY: "ban"})
	ls := c.Logs(LogQuery{Limit: 10})
	if len(ls) != 2 {
		t.Fatalf("%d lines", len(ls))
	}
	got := map[string]bool{}
	for _, l := range ls {
		got[l.Why] = true
	}
	if !got["ban"] || !got[""] || got["bad value"] {
		t.Errorf("why values %v", got)
	}
}
