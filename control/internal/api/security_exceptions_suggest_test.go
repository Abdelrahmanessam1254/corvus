package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"corvus/control/internal/exceptions"
	"corvus/control/internal/history"
	"corvus/control/internal/traffic"
)

// suggestEnv: a proxy host shop.example and a refused request of it in the recent log.
func suggestEnv(t *testing.T) (*fullEnv, int64, string) {
	e := newFullEnv(t)
	ph := e.must(201, "POST", "/api/proxy-hosts", map[string]any{"domains": []string{"shop.example", "www.shop.example"}, "forward_scheme": "http", "forward_host": "app", "forward_port": 8080})
	hostID := id(objOf(t, ph, "proxy_host"))
	rid := strings.Repeat("ab", 16)
	e.s.Traffic.Add(&traffic.Record{T: float64(time.Now().Unix()), H: "shop.example", M: "GET", U: "/item/42/search", S: 403, IP: "203.0.113.9",
		X: "sqli", RID: rid, WHY: "exploits:sqli"})
	return e, hostID, rid
}

func withHistory(t *testing.T, e *fullEnv) string {
	t.Helper()
	dir := t.TempDir()
	h := &history.Service{Dir: dir, Store: e.s.Store, Collector: e.s.Traffic}
	if err := h.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.s.History = h
	e.h = e.s.Handler()
	return filepath.Join(dir, "logs")
}

func TestSuggestExceptionAPI(t *testing.T) {
	e, hostID, rid := suggestEnv(t)
	op, viewer := e.as("operator"), e.as("viewer")

	// operators (as for creating exceptions); viewers may not
	if w, _ := e.zsAs(viewer, "POST", "/api/security-exceptions/suggest", map[string]any{"rid": rid}); w.Code != 403 {
		t.Fatalf("viewer: %d", w.Code)
	}
	// no CSRF header: refused like every other change
	if w, _ := e.do("POST", "/api/security-exceptions/suggest", map[string]any{"rid": rid}, withCookie(op)); w.Code != 403 {
		t.Fatalf("without the CSRF header: %d", w.Code)
	}
	w, m := e.zsAs(op, "POST", "/api/security-exceptions/suggest", map[string]any{"rid": strings.ToUpper(rid)})
	if w.Code != 200 || m["source"] != "recent" {
		t.Fatalf("suggest: %d %s", w.Code, w.Body)
	}
	sg := objOf(t, m, "suggestion")
	if sg["detection"] != "exploits:sqli" || sg["category"] != "cat:sqli" || sg["path"] != "/item/42/search" || sg["pattern"] != `^/item/[^/]+/search$` ||
		sg["host_id"] != float64(hostID) || sg["client"] != "203.0.113.9" || sg["network"] != "203.0.113.0/24" || sg["ref"] != rid {
		t.Fatalf("suggestion: %v", sg)
	}
	if !strings.Contains(strings.Join(auditActions(t, e.testEnv), " "), "traffic.logs_viewed") {
		t.Errorf("not audited")
	}
	// the input, with a reason, creates the exception
	in := objOf(t, m, "input")
	in["reason"] = "search terms"
	w, m = e.zsAs(op, "POST", "/api/security-exceptions", in)
	if w.Code != 201 {
		t.Fatalf("create from the suggestion: %d %s", w.Code, w.Body)
	}
	x := objOf(t, m, "exception")
	origin, _ := json.Marshal(x["origin"])
	if string(origin) != `{"kind":"suggest","ref":"`+rid+`"}` || x["review_at"] == nil {
		t.Errorf("created: %v", x)
	}

	// errors
	for name, c := range map[string]struct {
		body any
		code int
	}{
		"not a reference":  {map[string]any{"rid": "../../etc/passwd"}, 400},
		"short":            {map[string]any{"rid": "abc"}, 400},
		"negative time":    {map[string]any{"rid": rid, "t": -1}, 400},
		"unknown field":    {map[string]any{"rid": rid, "file": "/etc/passwd"}, 400},
		"not in the log":   {map[string]any{"rid": strings.Repeat("cd", 16)}, 404},
		"time as a string": {map[string]any{"rid": rid, "t": "x"}, 400},
	} {
		if w, _ := e.zsAs(op, "POST", "/api/security-exceptions/suggest", c.body); w.Code != c.code {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// requests no exception is suggested for: 422 with the reason
	n := 0
	for why, reason := range map[string]string{"ban": "ban", "rule:7": "rule", "challenge@under_attack": "feature", "body:regex-error": "evasion"} {
		n++
		r := strings.Repeat("0", 31) + string(rune('a'+n))
		e.s.Traffic.Add(&traffic.Record{T: float64(time.Now().Unix()), H: "shop.example", M: "GET", U: "/x", S: 403, IP: "203.0.113.9", RID: r, WHY: why})
		w, m := e.zsAs(op, "POST", "/api/security-exceptions/suggest", map[string]any{"rid": r})
		if w.Code != 422 || m["error"] != "not_suggestable" || m["reason"] != reason {
			t.Errorf("%s: %d %v", why, w.Code, m)
		}
	}
	// masked addresses: no address to offer, the network only
	e.s.Traffic.MaskIPs = func() bool { return true }
	_, m = e.zsAs(op, "POST", "/api/security-exceptions/suggest", map[string]any{"rid": rid})
	if sg := objOf(t, m, "suggestion"); sg["client"] != nil || sg["network"] != "203.0.113.0/24" || objOf(t, m, "item")["ip"] != "203.0.113.0" {
		t.Errorf("masked: %v", m)
	}
}

// A request from the stored request log: found by the day, suggested from a record
// written before 1.12.0 (no "why"); out of time: 504.
func TestSuggestFromHistory(t *testing.T) {
	e, _, _ := suggestEnv(t)
	op := e.as("operator")
	logs := withHistory(t, e)
	stored := strings.Repeat("cd", 16)
	line, _ := json.Marshal(traffic.Record{T: 946771200, H: "shop.example", M: "POST", U: "/upload", S: 403, IP: "2001:db8:1:2::9", BD: "php-object:block", RID: stored})
	if err := os.WriteFile(filepath.Join(logs, "access-2000-01-02.jsonl"), append(line, '\n'), 0o640); err != nil {
		t.Fatal(err)
	}
	w, m := e.zsAs(op, "POST", "/api/security-exceptions/suggest", map[string]any{"rid": stored, "t": 946771200})
	if w.Code != 200 || m["source"] != "history" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if sg := objOf(t, m, "suggestion"); sg["detection"] != "body:php-object" || sg["method"] != "POST" || sg["network"] != "2001:db8:1::/48" {
		t.Errorf("%v", sg)
	}
	old := refLookupBudget
	refLookupBudget = 0
	defer func() { refLookupBudget = old }()
	if w, _ := e.zsAs(op, "POST", "/api/security-exceptions/suggest", map[string]any{"rid": stored, "t": 946771200}); w.Code != 504 {
		t.Errorf("budget: %d", w.Code)
	}
}

func TestPreviewExceptionAPI(t *testing.T) {
	e, hostID, _ := suggestEnv(t)
	op, viewer := e.as("operator"), e.as("viewer")
	body := map[string]any{"scope": "hosts", "host_ids": []int64{hostID}, "skips": []string{"cat:sqli"},
		"match": map[string]any{"groups": [][]map[string]any{{{"field": "http.path_normalized", "operator": "under", "value": []string{"/item"}}}}}}

	if w, _ := e.zsAs(op, "POST", "/api/security-exceptions/preview", body); w.Code != 409 {
		t.Fatalf("without a stored request log: %d", w.Code)
	}
	logs := withHistory(t, e)
	now := time.Now().UTC()
	var data []byte
	for i, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.2"} {
		line, _ := json.Marshal(traffic.Record{T: float64(now.Add(-time.Duration(i+1) * time.Minute).Unix()), H: "shop.example", M: "GET", U: "/item/1", S: 403, IP: ip, X: "sqli", WHY: "exploits:sqli"})
		data = append(data, append(line, '\n')...)
	}
	if err := os.WriteFile(filepath.Join(logs, "access-"+now.Format("2006-01-02")+".jsonl"), data, 0o640); err != nil {
		t.Fatal(err)
	}
	if w, _ := e.zsAs(viewer, "POST", "/api/security-exceptions/preview", body); w.Code != 403 {
		t.Fatalf("viewer: %d", w.Code)
	}
	w, m := e.zsAs(op, "POST", "/api/security-exceptions/preview", body)
	if w.Code != 200 || m["log_mode"] != "notable" {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	p := objOf(t, m, "preview")
	if p["skipped"] != float64(3) || p["clients"] != float64(2) || p["files"] != float64(1) || len(p["samples"].([]any)) != 3 {
		t.Errorf("%v", p)
	}
	// what saving refuses, the preview refuses too
	bad := map[string]any{"scope": "hosts", "host_ids": []int64{hostID}, "skips": []string{"exploits:sqli"},
		"match": map[string]any{"groups": [][]map[string]any{{{"field": "http.body", "operator": "contains", "value": []string{"x"}}}}}}
	if w, m := e.zsAs(op, "POST", "/api/security-exceptions/preview", bad); w.Code != 422 || zsField(m) != "match.groups.0.0" {
		t.Errorf("http.body: %d %v", w.Code, m)
	}
	reserved := map[string]any{"scope": "hosts", "host_ids": []int64{hostID}, "skips": []string{"det:x"}, "match": body["match"]}
	if w, m := e.zsAs(op, "POST", "/api/security-exceptions/preview", reserved); w.Code != 422 || zsCode(m) != "reserved" {
		t.Errorf("reserved: %d %v", w.Code, m)
	}
	missingList := map[string]any{"scope": "hosts", "host_ids": []int64{hostID}, "skips": []string{"exploits:sqli"},
		"match": map[string]any{"groups": [][]map[string]any{{{"field": "ip.src", "operator": "in", "value": []string{"list:99"}}}}}}
	if w, _ := e.zsAs(op, "POST", "/api/security-exceptions/preview", missingList); w.Code != 422 {
		t.Errorf("unknown list: %d", w.Code)
	}
	// no file can be named: unknown fields are refused
	withFile := map[string]any{"scope": "hosts", "host_ids": []int64{hostID}, "skips": []string{"exploits:sqli"}, "match": body["match"], "dir": "/etc"}
	if w, _ := e.zsAs(op, "POST", "/api/security-exceptions/preview", withFile); w.Code != 400 {
		t.Errorf("a directory field: %d", w.Code)
	}
	// an IP list of the store is read
	lst := objOf(t, e.must(201, "POST", "/api/ip-lists", map[string]any{"name": "partners", "items": []string{"192.0.2.2"}}), "ip_list")
	withList := map[string]any{"scope": "hosts", "host_ids": []int64{hostID}, "skips": []string{"exploits:sqli"},
		"match": map[string]any{"groups": [][]map[string]any{{{"field": "ip.src", "operator": "in", "value": []string{"list:" + itoa(id(lst))}}}}}}
	if w, m := e.zsAs(op, "POST", "/api/security-exceptions/preview", withList); w.Code != 200 || objOf(t, m, "preview")["skipped"] != float64(2) {
		t.Errorf("list: %d %s", w.Code, w.Body)
	}
	// log mode off: 409
	e.must(200, "PUT", "/api/settings/retention", map[string]any{"log_mode": "off", "log_days": 14, "log_max_mb": 1024, "stats_days": 30, "events_days": 30})
	if w, m := e.zsAs(op, "POST", "/api/security-exceptions/preview", body); w.Code != 409 || m["error"] != "history_off" {
		t.Errorf("log mode off: %d %v", w.Code, m)
	}
}

// One preview at a time: 429 while another runs.
func TestPreviewBusyAPI(t *testing.T) {
	e, hostID, _ := suggestEnv(t)
	op := e.as("operator")
	withHistory(t, e)
	body := map[string]any{"scope": "hosts", "host_ids": []int64{hostID}, "skips": []string{"exploits:sqli"},
		"match": map[string]any{"groups": [][]map[string]any{{{"field": "http.path_normalized", "operator": "eq", "value": []string{"/x"}}}}}}
	release := exceptions.HoldSlotForTest()
	defer release()
	if w, m := e.zsAs(op, "POST", "/api/security-exceptions/preview", body); w.Code != 429 || m["error"] != "busy" {
		t.Errorf("busy: %d %v", w.Code, m)
	}
}
