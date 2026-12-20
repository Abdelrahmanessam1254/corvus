package validate

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"corvus/control/internal/store"
)

func exc(skips []string, conds ...store.Condition) *store.SecurityException {
	return &store.SecurityException{Name: "search", Reason: "the search box sends SQL words", Scope: "hosts", HostIDs: []int64{1},
		Match: store.Expression{Groups: [][]store.Condition{conds}}, Skips: skips}
}

func npath(op, v string) store.Condition {
	return store.Condition{Field: "http.path_normalized", Operator: op, Value: []string{v}}
}

func codes(err error) []string {
	var es Errors
	if !errors.As(err, &es) {
		return nil
	}
	out := []string{}
	for _, e := range es {
		out = append(out, e.Field+":"+e.Code)
	}
	return out
}

var hostOK = func(id int64) bool { return id < 10 }

func TestSecurityExceptionValid(t *testing.T) {
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	exp := now.Add(48 * time.Hour)
	review := now.Add(24 * time.Hour)
	e := exc([]string{" exploits:sqli ", "exploits:sqli", "cat:deser", "body:php-object", "challenge", "autoban", "body:custom-sig", "scenario:http-probing"},
		npath("under", " /search "),
		store.Condition{Field: "http.method", Operator: "in", Value: []string{"get", "post"}},
		store.Condition{Field: "ip.src", Operator: "not_in", Value: []string{"192.0.2.0/24", "list:3"}},
		store.Condition{Field: "ip.country", Operator: "in", Value: []string{"kr"}},
		store.Condition{Field: "http.host", Operator: "in", Value: []string{"Shop.Example.COM."}, CI: true},
	)
	e.Name, e.HostIDs, e.ExpiresAt, e.ReviewAt = "  Search ", []int64{1, 2, 1}, &exp, &review
	if err := SecurityException(e, []string{"capacity_hole"}, now, func(int64) string { return store.ListKindIP }, hostOK); err != nil {
		t.Fatal(err)
	}
	g := e.Match.Groups[0]
	if e.Name != "Search" || !slices.Equal(e.HostIDs, []int64{1, 2}) || g[0].Value[0] != "/search" ||
		!slices.Equal(g[1].Value, []string{"GET", "POST"}) || g[3].Value[0] != "KR" || g[4].Value[0] != "shop.example.com" || g[4].CI {
		t.Fatalf("normalised: %+v", e)
	}
	if !slices.Equal(e.Skips, []string{"exploits:sqli", "cat:deser", "body:php-object", "challenge", "autoban", "body:custom-sig", "scenario:http-probing"}) {
		t.Fatalf("skips %q", e.Skips)
	}
	// challenge also skips the under-attack challenge
	if w := ExceptionWarnings(e); !slices.Equal(w, []string{"capacity_hole"}) {
		t.Fatalf("warnings %q", w)
	}
}

func TestSecurityExceptionRefused(t *testing.T) {
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	cases := map[string]struct {
		e    *store.SecurityException
		want string
	}{
		"body field":       {exc([]string{"challenge"}, store.Condition{Field: "http.body", Operator: "contains", Value: []string{"x"}}), "match.groups.0.0:not_allowed"},
		"user agent":       {exc([]string{"challenge"}, store.Condition{Field: "http.user_agent", Operator: "eq", Value: []string{"x"}}), "match.groups.0.0:not_allowed"},
		"referer":          {exc([]string{"challenge"}, store.Condition{Field: "http.referer", Operator: "exists"}), "match.groups.0.0:not_allowed"},
		"raw path":         {exc([]string{"challenge"}, store.Condition{Field: "http.path", Operator: "eq", Value: []string{"/"}}), "match.groups.0.0:not_allowed"},
		"negative path":    {exc([]string{"challenge"}, npath("ne", "/x")), "match.groups.0.0:not_allowed"},
		"starts_with":      {exc([]string{"challenge"}, npath("starts_with", "/x")), "match.groups.0.0:not_allowed"},
		"header ne":        {exc([]string{"challenge"}, store.Condition{Field: "http.header", Name: "x-a", Operator: "ne", Value: []string{"1"}}), "match.groups.0.0:not_allowed"},
		"country not_in":   {exc([]string{"challenge"}, store.Condition{Field: "ip.country", Operator: "not_in", Value: []string{"KR"}}), "match.groups.0.0:not_allowed"},
		"relative path":    {exc([]string{"challenge"}, npath("under", "api")), "match.groups.0.0:invalid"},
		"bad regex":        {exc([]string{"challenge"}, npath("matches", "(")), "match.groups.0.0:invalid"},
		"long regex":       {exc([]string{"challenge"}, npath("matches", strings.Repeat("a", MaxRegexLen+1))), "match.groups.0.0:invalid"},
		"bad host":         {exc([]string{"challenge"}, store.Condition{Field: "http.host", Operator: "eq", Value: []string{"*.example.com"}}), "match.groups.0.0:invalid"},
		"bad network":      {exc([]string{"challenge"}, store.Condition{Field: "ip.src", Operator: "in", Value: []string{"nope"}}), "match.groups.0.0:invalid"},
		"no condition":     {exc([]string{"challenge"}), "match:required"},
		"unknown skip":     {exc([]string{"nope"}, npath("eq", "/")), "skips[0]:invalid"},
		"unknown scenario": {exc([]string{"scenario:nope"}, npath("eq", "/")), "skips[0]:invalid"},
		"evasion skip":     {exc([]string{"body:regex-error"}, npath("eq", "/")), "skips[0]:not_skippable"},
		"reserved det":     {exc([]string{"det:sqli-001"}, npath("eq", "/")), "skips[0]:reserved"},
		"reserved policy":  {exc([]string{"ratelimit:4"}, npath("eq", "/")), "skips[0]:reserved"},
		"reserved bot":     {exc([]string{"bot:googlebot"}, npath("eq", "/")), "skips[0]:reserved"},
		"no skips":         {exc(nil, npath("eq", "/")), "skips:required"},
		"too many skips":   {exc(slices.Repeat([]string{"challenge"}, MaxExceptionSkips+1), npath("eq", "/")), "skips:too_many"},
		"no reason": {func() *store.SecurityException {
			e := exc([]string{"challenge"}, npath("eq", "/"))
			e.Reason = " "
			return e
		}(), "reason:required"},
		"long reason": {func() *store.SecurityException {
			e := exc([]string{"challenge"}, npath("eq", "/"))
			e.Reason = strings.Repeat("r", 501)
			return e
		}(), "reason:invalid"},
		"long name": {func() *store.SecurityException {
			e := exc([]string{"challenge"}, npath("eq", "/"))
			e.Name = strings.Repeat("가", 43)
			return e
		}(), "name:invalid"},
		"no hosts": {func() *store.SecurityException {
			e := exc([]string{"challenge"}, npath("eq", "/"))
			e.HostIDs = nil
			return e
		}(), "host_ids:required"},
		"unknown host": {func() *store.SecurityException {
			e := exc([]string{"challenge"}, npath("eq", "/"))
			e.HostIDs = []int64{42}
			return e
		}(), "host_ids:not_found"},
		"bad scope": {func() *store.SecurityException {
			e := exc([]string{"challenge"}, npath("eq", "/"))
			e.Scope = "x"
			return e
		}(), "scope:invalid"},
		"expired": {func() *store.SecurityException {
			e := exc([]string{"challenge"}, npath("eq", "/"))
			e.ExpiresAt = &past
			return e
		}(), "expires_at:invalid"},
		"review after expiry": {func() *store.SecurityException {
			e := exc([]string{"challenge"}, npath("eq", "/"))
			exp, rev := now.Add(time.Hour), now.Add(2*time.Hour)
			e.ExpiresAt, e.ReviewAt = &exp, &rev
			return e
		}(), "review_at:invalid"},
		"too many groups": {func() *store.SecurityException {
			e := exc([]string{"challenge"}, npath("eq", "/"))
			e.Match.Groups = slices.Repeat(e.Match.Groups, MaxExceptionGroups+1)
			return e
		}(), "match:too_many"},
		"too many conditions": {exc([]string{"challenge"}, slices.Repeat([]store.Condition{npath("eq", "/")}, MaxExceptionConds+1)...), "match:too_many"},
		"empty group": {func() *store.SecurityException {
			e := exc([]string{"challenge"}, npath("eq", "/"))
			e.Match.Groups = append(e.Match.Groups, []store.Condition{})
			return e
		}(), "match:invalid"},
	}
	for name, tc := range cases {
		err := SecurityException(tc.e, ConfirmClasses, now, nil, hostOK)
		if !slices.Contains(codes(err), tc.want) {
			t.Errorf("%s: %v, want %s", name, codes(err), tc.want)
		}
	}
}

// Exceptions that open a hole must be confirmed: missing confirmations are listed.
func TestSecurityExceptionConfirmations(t *testing.T) {
	e := exc([]string{"ratelimit", "body"}, store.Condition{Field: "http.header", Name: "X-Token", Operator: "eq", Value: []string{"abc"}, CI: true})
	e.Scope = "all"
	err := SecurityException(e, []string{"body_off"}, time.Time{}, nil, nil)
	want := []string{"confirm:confirm_required", "confirm:confirm_required", "confirm:confirm_required"}
	if !slices.Equal(codes(err), want) {
		t.Fatalf("missing confirmations: %v", codes(err))
	}
	var es Errors
	errors.As(err, &es)
	if es[0].Message != "all_hosts" || es[1].Message != "capacity_hole" || es[2].Message != "client_controlled" {
		t.Fatalf("listed: %+v", es)
	}
	if !e.Match.Groups[0][0].CI || e.Match.Groups[0][0].Name != "x-token" {
		t.Fatalf("header condition: %+v", e.Match.Groups[0][0])
	}
	if err := SecurityException(e, ConfirmClasses, time.Time{}, nil, nil); err != nil {
		t.Fatal(err)
	}
	for skip, want := range map[string]string{"waitroom": "capacity_hole", "under_attack": "capacity_hole", "body:too_large": "body_off",
		"body:encoded": "body_off", "challenge": "capacity_hole", "autoban": "", "exploits:sqli": ""} {
		e := exc([]string{skip}, npath("eq", "/"))
		w := ExceptionWarnings(e)
		if (want == "" && len(w) != 0) || (want != "" && !slices.Equal(w, []string{want})) {
			t.Errorf("%s: warnings %q", skip, w)
		}
	}
	if f := ExceptionFields(); len(f) != 6 || !slices.Equal(f["ip.src"], []string{"in", "not_in"}) {
		t.Errorf("fields %v", f)
	}
}

func FuzzSecurityException(f *testing.F) {
	f.Add("search", "why", "http.path_normalized", "under", "/api", "exploits:sqli", "hosts")
	f.Add("x", "", "http.header", "eq", "\x00", "body:regex-error", "all")
	f.Add("가", "r", "ip.src", "not_in", "list:1", "det:x", "")
	f.Fuzz(func(t *testing.T, name, reason, field, op, value, skip, scope string) {
		e := &store.SecurityException{Name: name, Reason: reason, Scope: scope, HostIDs: []int64{1},
			Match: store.Expression{Groups: [][]store.Condition{{{Field: field, Name: "x-a", Operator: op, Value: []string{value}}}}},
			Skips: []string{skip}}
		if err := SecurityException(e, ConfirmClasses, time.Time{}, func(int64) string { return store.ListKindIP }, hostOK); err != nil {
			return
		}
		// what was accepted is normalised and passes again, and stays inside the limits
		if _, ok := exceptionOps[e.Match.Groups[0][0].Field]; !ok || len(e.Skips) != 1 || e.Reason == "" {
			t.Fatalf("accepted %+v", e)
		}
		if err := SecurityException(e, ConfirmClasses, time.Time{}, func(int64) string { return store.ListKindIP }, hostOK); err != nil {
			t.Fatalf("normalised exception refused: %v", err)
		}
	})
}
