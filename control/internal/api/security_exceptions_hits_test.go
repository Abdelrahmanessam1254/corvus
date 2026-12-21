package api

import (
	"testing"
	"time"

	"corvus/control/internal/store"
	"corvus/control/internal/traffic"
)

func excHit(e *fullEnv, id int64, at time.Time, n int) {
	for i := 0; i < n; i++ {
		e.s.Traffic.Add(&traffic.Record{T: float64(at.Unix()), H: "x.example.com", M: "GET", U: "/search", S: 200, IP: "203.0.113.9",
			EXC: ":" + itoa(id) + ">exploits:sqli"})
	}
}

// The list and the detail carry the hits of the last 24 hours and the last hit; the
// detail endpoint the hours of the last 7 days. Deleting an exception removes its
// counters.
func TestSecurityExceptionHitsAPI(t *testing.T) {
	e := newFullEnv(t)
	viewer := e.as("viewer")
	x := objOf(t, e.must(201, "POST", "/api/security-exceptions", excBody("search", []string{"exploits:sqli"}, nil)), "exception")
	xid := id(x)
	path := "/api/security-exceptions/" + itoa(xid)

	// without the history database nothing is counted: null, not zero
	if x["hits_24h"] != nil || x["last_hit_at"] != nil || x["stale"] != false {
		t.Fatalf("created without history: %v", x)
	}
	excHit(e, xid, time.Now(), 2)
	if l := e.getList("/api/security-exceptions", viewer); l[0]["hits_24h"] != nil || l[0]["last_hit_at"] != nil || l[0]["stale"] != false {
		t.Fatalf("list without history: %v", l[0])
	}
	w, h := e.do("GET", path+"/hits", nil, withCookie(viewer))
	if w.Code != 200 || h["counted"] != false || h["hits_24h"] != nil || h["since"] != nil || len(h["hours"].([]any)) != 0 || h["stale_after_days"].(float64) != 30 {
		t.Fatalf("hits without history: %d %v", w.Code, h)
	}
	// deleting works without it too
	y := objOf(t, e.must(201, "POST", "/api/security-exceptions", excBody("other", []string{"exploits:xss"}, nil)), "exception")
	excHit(e, id(y), time.Now(), 1)
	e.must(200, "DELETE", "/api/security-exceptions/"+itoa(id(y)), nil)
	if _, ok := e.s.Traffic.ExceptionHits(time.Now())[id(y)]; ok {
		t.Fatal("counters of the deleted exception are still in the collector")
	}

	withHistory(t, e)
	now := time.Now()
	excHit(e, xid, now.Add(-30*time.Hour), 4) // out of the 24 hours, inside the 7 days: not stored, so not in the series
	excHit(e, xid, now, 1)
	l := e.getList("/api/security-exceptions", viewer)
	if l[0]["hits_24h"].(float64) != 3 || l[0]["last_hit_at"] == nil || l[0]["stale"] != false {
		t.Fatalf("list: %v", l[0])
	}
	if w, g := e.do("GET", path, nil, withCookie(viewer)); w.Code != 200 || g["hits_24h"].(float64) != 3 {
		t.Fatalf("get: %d %v", w.Code, g)
	}
	w, h = e.do("GET", path+"/hits", nil, withCookie(viewer))
	hours, _ := h["hours"].([]any)
	if w.Code != 200 || h["counted"] != true || h["hits_24h"].(float64) != 3 || h["hits_7d"].(float64) != 3 || h["since"] == nil ||
		h["last_hit_at"] == nil || h["step"].(float64) != 3600 || len(hours) != 7*24 {
		t.Fatalf("hits: %d %v", w.Code, h)
	}
	last := hours[len(hours)-1].(map[string]any)
	if last["n"].(float64) != 3 || int64(last["t"].(float64)) != now.Unix()-now.Unix()%3600 {
		t.Fatalf("current hour: %v", last)
	}
	// an update answers with the counters as well
	upd := excBody("search 2", []string{"exploits:sqli"}, nil)
	if x := objOf(t, e.must(200, "PUT", path, upd), "exception"); x["hits_24h"].(float64) != 3 {
		t.Fatalf("updated: %v", x)
	}

	if w, _ := e.do("GET", "/api/security-exceptions/9999/hits", nil, withCookie(viewer)); w.Code != 404 {
		t.Fatalf("hits of a missing exception: %d", w.Code)
	}
	if w, _ := e.do("GET", "/api/security-exceptions/x/hits", nil, withCookie(viewer)); w.Code != 400 && w.Code != 404 {
		t.Fatalf("hits with a bad id: %d", w.Code)
	}
	if w, _ := e.do("GET", path+"/hits", nil); w.Code != 401 {
		t.Fatalf("hits without a session: %d", w.Code)
	}

	// delete: the counters go with it
	e.must(200, "DELETE", path, nil)
	if _, ok := e.s.Traffic.ExceptionHits(time.Now())[xid]; ok {
		t.Fatal("counters of the deleted exception are still in the collector")
	}
	if series, lastHit, err := e.s.History.ExceptionSeries(t.Context(), xid, time.Now()); err != nil || lastHit != nil || series[len(series)-1].N != 0 {
		t.Fatalf("series after the delete: %v %v %v", series[len(series)-1], lastHit, err)
	}
}

func TestExceptionStale(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	ago := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	old := func() exceptionView {
		return exceptionView{SecurityException: store.SecurityException{Enabled: true, CreatedAt: now.Add(-90 * day), UpdatedAt: now.Add(-60 * day)}}
	}
	for _, c := range []struct {
		name  string
		edit  func(v *exceptionView)
		since time.Duration
		last  *time.Time
		want  bool
	}{
		{"never used", nil, 40 * day, nil, true},
		{"used long ago", nil, 40 * day, ago(31 * day), true},
		{"used recently", nil, 40 * day, ago(29 * day), false},
		{"counting began recently", nil, 10 * day, nil, false},
		{"disabled", func(v *exceptionView) { v.Enabled = false }, 40 * day, nil, false},
		{"expired", func(v *exceptionView) { v.Expired = true }, 40 * day, nil, false},
		{"orphaned", func(v *exceptionView) { v.Orphaned = true }, 40 * day, nil, false},
		{"new", func(v *exceptionView) { v.CreatedAt, v.UpdatedAt = now.Add(-5*day), now.Add(-5*day) }, 40 * day, nil, false},
		{"changed recently", func(v *exceptionView) { v.UpdatedAt = now.Add(-day) }, 40 * day, nil, false},
	} {
		v := old()
		if c.edit != nil {
			c.edit(&v)
		}
		if got := exceptionStale(&v, now.Add(-c.since), c.last, now); got != c.want {
			t.Errorf("%s: stale = %v, want %v", c.name, got, c.want)
		}
	}
	// fill: counted and stale; not counted leaves the fields empty
	v := old()
	excHits{counted: true, since: now.Add(-40 * day), hits: map[int64]traffic.ExceptionHit{}}.fill(&v, now)
	if v.Hits24h == nil || *v.Hits24h != 0 || v.LastHitAt != nil || !v.Stale {
		t.Errorf("fill: %+v", v)
	}
	v = old()
	excHits{}.fill(&v, now)
	if v.Hits24h != nil || v.Stale {
		t.Errorf("fill without history: %+v", v)
	}
}
