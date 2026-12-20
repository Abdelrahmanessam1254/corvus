package compiler

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"corvus/control/internal/sigs"
	"corvus/control/internal/store"
)

// rules.json carries the exceptions that apply now (enabled, not expired, with a host),
// cat:<category> expanded with the active bundle's signatures; each proxy host lists the
// ones that apply to it ("ex") and the stages they change ("exf").
func TestRenderExceptions(t *testing.T) {
	c, st := renderPagesEnv(t)
	c.Bundle = func() *sigs.Bundle {
		return &sigs.Bundle{Signatures: []sigs.Signature{
			{ID: "php-object", Pattern: "x"}, {ID: "java-deser", Pattern: "y"}, {ID: "new-deser", Pattern: "z", Category: "deser"}, {ID: "odd", Pattern: "w"}}}
	}
	ctx := context.Background()
	var hosts []*store.ProxyHost
	for i, on := range []bool{true, true, false} {
		h := &store.ProxyHost{Domains: []string{"h" + strconv.Itoa(i) + ".example.com"}, ForwardScheme: "http", ForwardHost: "app", ForwardPort: 80, Enabled: on}
		if err := st.SaveProxyHost(ctx, h); err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, h)
	}
	gone := &store.ProxyHost{Domains: []string{"gone.example.com"}, ForwardScheme: "http", ForwardHost: "app", ForwardPort: 80, Enabled: true}
	if err := st.SaveProxyHost(ctx, gone); err != nil {
		t.Fatal(err)
	}
	ipl := &store.IPList{Name: "partners", Kind: store.ListKindIP, Items: []string{"198.51.100.0/24"}}
	if err := st.SaveIPList(ctx, ipl); err != nil {
		t.Fatal(err)
	}
	path := store.Condition{Field: "http.path_normalized", Operator: "under", Value: []string{"/api"}}
	future, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	mk := func(name, scope string, hostIDs []int64, skips []string, on bool, exp *time.Time, conds ...store.Condition) *store.SecurityException {
		return &store.SecurityException{Name: name, Reason: "r", Enabled: on, Scope: scope, HostIDs: hostIDs, Skips: skips, ExpiresAt: exp,
			Match: store.Expression{Groups: [][]store.Condition{conds}}}
	}
	all := mk("all", "all", nil, []string{"cat:deser", "challenge"}, true, &future, path)
	webhook := mk("webhook", "hosts", []int64{hosts[1].ID, hosts[2].ID}, []string{"waitroom", "autoban", "scenario:sensitive-files"}, true, nil,
		store.Condition{Field: "ip.src", Operator: "in", Value: []string{"192.0.2.0/24", "list:" + strconv.FormatInt(ipl.ID, 10)}})
	off := mk("off", "all", nil, []string{"ratelimit"}, false, nil, path)
	expired := mk("expired", "all", nil, []string{"ratelimit"}, true, &past, path)
	orphan := mk("orphan", "hosts", []int64{gone.ID}, []string{"ratelimit"}, true, nil, path)
	disabledHost := mk("disabled host", "hosts", []int64{hosts[2].ID}, []string{"ratelimit"}, true, nil, path)
	for _, e := range []*store.SecurityException{all, webhook, off, expired, orphan, disabledHost} {
		if err := st.SaveSecurityException(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.DeleteProxyHost(ctx, gone.ID); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "v1")
	if err := c.Render(ctx, st, dir); err != nil {
		t.Fatal(err)
	}
	raw := readFile(t, filepath.Join(dir, "rules.json"))
	var rules rulesFile
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		t.Fatal(err)
	}
	if len(rules.Exceptions) != 2 {
		t.Fatalf("exceptions: %+v", rules.Exceptions)
	}
	e1, e2 := rules.Exceptions[0], rules.Exceptions[1]
	if e1.ID != all.ID || e1.Exp != future.Unix() || !slices.Equal(e1.Skip, []string{"body:java-deser", "body:new-deser", "body:php-object", "challenge"}) ||
		len(e1.Match) != 1 || e1.Match[0][0].Op != "under" || e1.Match[0][0].Field != "http.path_normalized" {
		t.Errorf("all hosts: %+v", e1)
	}
	if !slices.Contains(e2.Skip, "scenario:sensitive-files") {
		t.Errorf("webhook: scenario skip not sent to the gateway: %v", e2.Skip)
	}
	if e2.ID != webhook.ID || e2.Exp != 0 || e2.Match[0][0].Values[0] != "c0000200/24" || len(e2.Match[0][0].Lists) != 1 {
		t.Errorf("webhook: %+v", e2)
	}
	h0, h1 := rules.Hosts[strconv.FormatInt(hosts[0].ID, 10)], rules.Hosts[strconv.FormatInt(hosts[1].ID, 10)]
	if !slices.Equal(h0.Ex, []int{1}) || h0.Exf != 2|4 {
		t.Errorf("host 0: ex %v exf %d", h0.Ex, h0.Exf)
	}
	if !slices.Equal(h1.Ex, []int{1, 2}) || h1.Exf != 2|4|16|32 {
		t.Errorf("host 1: ex %v exf %d", h1.Ex, h1.Exf)
	}
	if rules.Detections["body:new-deser"] != "deser" || rules.Detections["body:odd"] != "other" {
		t.Errorf("detections: %v", rules.Detections)
	}
	// no exception: nothing in rules.json, nothing per host
	for _, e := range []*store.SecurityException{all, webhook, disabledHost} {
		if err := st.DeleteSecurityException(ctx, e.ID); err != nil {
			t.Fatal(err)
		}
	}
	dir2 := filepath.Join(t.TempDir(), "v2")
	if err := c.Render(ctx, st, dir2); err != nil {
		t.Fatal(err)
	}
	raw = readFile(t, filepath.Join(dir2, "rules.json"))
	if strings.Contains(raw, `"exceptions"`) || strings.Contains(raw, `"ex":`) || strings.Contains(raw, `"exf":`) {
		t.Errorf("no exceptions: %s", raw)
	}
	// an exception stored with something validation refuses stops the deployment
	bad := mk("bad", "all", nil, []string{"body:regex-error"}, true, nil, path)
	if err := st.SaveSecurityException(ctx, bad); err != nil {
		t.Fatal(err)
	}
	if err := c.Render(ctx, st, filepath.Join(t.TempDir(), "v3")); err == nil || !strings.Contains(err.Error(), "security exception") {
		t.Fatalf("invalid exception rendered: %v", err)
	}
}
