package traffic

import (
	"fmt"
	"reflect"
	"testing"
	"time"
)

func TestExceptionIDs(t *testing.T) {
	for in, want := range map[string][]int64{
		"":                                 nil,
		"no colon":                         nil,
		":":                                nil,
		"a:12>autoban":                     {12},
		"aw:12>autoban;12>waitroom":        {12},
		"c:12>challenge;9>exploits:sqli":   {12, 9},
		":r7>body:php-object":              nil, // a skip rule, not an exception
		"b:r7>body;3>body:x+2":             {3},
		":+3":                              nil,
		":0>x;-4>x;1x>y;>z;5":              nil,
		":99999999999999999999>challenge":  nil, // longer than an id can be
		"c:7>challenge;r7>exploits;8>body": {7, 8},
	} {
		if got := ExceptionIDs(in); !reflect.DeepEqual(got, want) {
			t.Errorf("ExceptionIDs(%q) = %v, want %v", in, got, want)
		}
	}
	// more distinct ids than one record can hold: the rest is left out
	long := ":"
	for i := 1; i <= 40; i++ {
		long += fmt.Sprintf("%d>x;", i)
	}
	if got := ExceptionIDs(long); len(got) != maxExcPerRecord || got[0] != 1 {
		t.Errorf("long field: %v", got)
	}
}

// Hits are counted per exception and hour; a request counts once per exception, skip
// rules are not counted, and only the last 24 hours add up.
func TestExceptionHits(t *testing.T) {
	c := New()
	now := time.Unix(1_800_000_000, 0).Add(30 * time.Minute) // half past an hour
	ts := func(ago time.Duration) float64 { return float64(now.Add(-ago).Unix()) }
	c.Add(&Record{T: ts(time.Minute), H: "h", U: "/a", S: 200, EXC: "a:12>autoban"})
	c.Add(&Record{T: ts(2 * time.Minute), H: "h", U: "/a", S: 200, EXC: "aw:12>autoban;12>waitroom;9>exploits:sqli"})
	c.Add(&Record{T: ts(3 * time.Hour), H: "h", U: "/a", S: 200, EXC: "c:9>challenge"})
	c.Add(&Record{T: ts(time.Minute), H: "h", U: "/a", S: 200, EXC: ":r7>exploits"})
	c.Add(&Record{T: ts(time.Minute), H: "h", U: "/a", S: 200})

	hits := c.ExceptionHits(now)
	if len(hits) != 2 || hits[12].Hits24h != 2 || hits[9].Hits24h != 2 {
		t.Fatalf("hits: %+v", hits)
	}
	if l := hits[12].Last; l == nil || l.Unix() != now.Add(-time.Minute).Unix() {
		t.Errorf("last hit of 12: %v", l)
	}
	if l := hits[9].Last; l == nil || l.Unix() != now.Add(-2*time.Minute).Unix() {
		t.Errorf("last hit of 9: %v", l)
	}
	hours, last := c.ExceptionHours(9, now)
	h0 := now.Unix() - now.Unix()%3600
	if len(hours) != 2 || hours[h0] != 1 || hours[h0-3*3600] != 1 || last == nil {
		t.Errorf("hours of 9: %v %v", hours, last)
	}
	if hours, last := c.ExceptionHours(77, now); len(hours) != 0 || last != nil {
		t.Errorf("unknown exception: %v %v", hours, last)
	}

	// a day later the hits are out of the window; the last hit time stays
	later := now.Add(26 * time.Hour)
	if h := c.ExceptionHits(later)[12]; h.Hits24h != 0 || h.Last == nil {
		t.Errorf("a day later: %+v", h)
	}
	// and the ring slot is reused for the new hour
	c.Add(&Record{T: float64(now.Add(24 * time.Hour).Unix()), H: "h", U: "/a", S: 200, EXC: "a:12>autoban"})
	if h := c.ExceptionHits(later)[12]; h.Hits24h != 1 {
		t.Errorf("reused slot: %+v", h)
	}

	c.ForgetException(12)
	if _, ok := c.ExceptionHits(later)[12]; ok {
		t.Error("forgotten exception still counted")
	}
	if gone := c.KeepExceptions(func(id int64) bool { return id != 9 }); len(gone) != 1 || gone[0] != 9 || len(c.ExceptionHits(later)) != 0 {
		t.Errorf("KeepExceptions: %v", gone)
	}
}

// "Last 24 hours" is the current hour and the 23 before it: the hour that began 24 hours
// before the current one is outside, although its ring slot is reused only by the first
// hit of the current hour. The list, the series and a restart give the same number.
func TestExceptionHitsWindow(t *testing.T) {
	c := New()
	h0 := int64(1_800_000_000) - 1_800_000_000%3600
	at := func(sec int64) time.Time { return time.Unix(sec, 0) }
	for i := 0; i < 100; i++ {
		c.Add(&Record{T: float64(h0 + 600), H: "h", U: "/a", S: 200, EXC: "a:5>autoban"})
	}
	c.Add(&Record{T: float64(h0 + 3600 + 5), H: "h", U: "/a", S: 200, EXC: "a:5>autoban"})
	for _, tc := range []struct {
		now  int64
		want int64
	}{
		{h0 + 3599, 100},
		{h0 + 23*3600 + 3599, 101}, // the last second in which the first hour is inside
		{h0 + 24*3600, 1},          // 24 hours after the start of that hour: outside
		{h0 + 24*3600 + 3540, 1},   // also at the end of the hour, with no new hit
		{h0 + 25*3600, 0},
	} {
		now := at(tc.now)
		if got := c.ExceptionHits(now)[5].Hits24h; got != tc.want {
			t.Errorf("hits at +%ds: %d, want %d", tc.now-h0, got, tc.want)
		}
		hours, _ := c.ExceptionHours(5, now)
		var sum int64
		for _, n := range hours {
			sum += n
		}
		if sum != tc.want {
			t.Errorf("hours at +%ds: %d, want %d", tc.now-h0, sum, tc.want)
		}
		// a restart at that moment gives the same number
		all, last, _ := c.ExceptionHitsAfter(0)
		r := New()
		r.RestoreExceptionHits(all, last, now)
		if got := r.ExceptionHits(now)[5].Hits24h; got != tc.want {
			t.Errorf("restored at +%ds: %d, want %d", tc.now-h0, got, tc.want)
		}
	}
	if got := ExceptionWindowStart(at(h0 + 24*3600 + 3540)); got != h0+3600 {
		t.Errorf("window start: %d", got-h0)
	}
}

// A flood naming ever new ids does not grow the collector: at most maxExcStats ids are
// tracked, each with a fixed ring.
func TestExceptionHitsBounded(t *testing.T) {
	c := New()
	now := time.Now()
	for i := 1; i <= maxExcStats+500; i++ {
		c.Add(&Record{T: float64(now.Unix()), H: "h", U: "/a", S: 200, EXC: fmt.Sprintf("a:%d>autoban", i)})
	}
	hits := c.ExceptionHits(now)
	if len(hits) != maxExcStats {
		t.Fatalf("tracked ids: %d", len(hits))
	}
	if _, ok := hits[int64(maxExcStats+1)]; ok {
		t.Error("an id over the cap is tracked")
	}
	// known ids keep counting at the cap
	c.Add(&Record{T: float64(now.Unix()), H: "h", U: "/a", S: 200, EXC: "a:1>autoban"})
	if c.ExceptionHits(now)[1].Hits24h != 2 {
		t.Error("known id not counted at the cap")
	}
}

// What changed since a watermark is handed out once; hour counts are totals.
func TestExceptionHitsAfterAndRestore(t *testing.T) {
	c := New()
	now := time.Unix(1_800_000_000, 0).Add(10 * time.Minute)
	t0 := float64(now.Unix())
	c.Add(&Record{T: t0, H: "h", U: "/a", S: 200, EXC: "a:5>autoban"})
	c.Add(&Record{T: t0, H: "h", U: "/a", S: 200, EXC: "a:5>autoban"})
	hours, last, seq := c.ExceptionHitsAfter(0)
	if len(hours) != 1 || hours[0].ID != 5 || hours[0].N != 2 || hours[0].Start != now.Unix()-now.Unix()%3600 || last[5] != t0 || seq != 2 {
		t.Fatalf("first: %+v %v %d", hours, last, seq)
	}
	if hours, last, seq2 := c.ExceptionHitsAfter(seq); len(hours) != 0 || len(last) != 0 || seq2 != seq {
		t.Fatalf("nothing new: %+v %v %d", hours, last, seq2)
	}
	c.Add(&Record{T: t0 + 1, H: "h", U: "/a", S: 200, EXC: "a:5>autoban"})
	if hours, last, _ := c.ExceptionHitsAfter(seq); len(hours) != 1 || hours[0].N != 3 || last[5] != t0+1 {
		t.Fatalf("after one more: %+v %v", hours, last)
	}

	// restore: hours of the last 24 are loaded, older, future and invalid ones are not
	c2 := New()
	h0 := now.Unix() - now.Unix()%3600
	c2.RestoreExceptionHits([]ExceptionHour{
		{ID: 5, Start: h0, N: 3}, {ID: 5, Start: h0 - 2*3600, N: 4},
		{ID: 5, Start: h0 - 30*3600, N: 100}, {ID: 5, Start: h0 + 3600, N: 100}, {ID: 5, Start: h0 - 5, N: 100},
		{ID: 0, Start: h0, N: 100}, {ID: 6, Start: h0, N: 0},
	}, map[int64]float64{5: t0 + 1, 8: t0 - 40*86400, 0: t0}, now)
	hits := c2.ExceptionHits(now)
	if hits[5].Hits24h != 7 || hits[5].Last == nil || hits[5].Last.Unix() != int64(t0)+1 {
		t.Errorf("restored: %+v", hits[5])
	}
	if h, ok := hits[8]; !ok || h.Hits24h != 0 || h.Last == nil {
		t.Errorf("only a last hit time: %+v %v", h, ok)
	}
	if len(hits) != 2 {
		t.Errorf("restored ids: %+v", hits)
	}
	// restored values are not handed out again, later hits add to them
	if hours, _, _ := c2.ExceptionHitsAfter(0); len(hours) != 0 {
		t.Errorf("restored hours handed out: %+v", hours)
	}
	c2.Add(&Record{T: t0 + 2, H: "h", U: "/a", S: 200, EXC: "a:5>autoban"})
	if hours, _, _ := c2.ExceptionHitsAfter(0); len(hours) != 1 || hours[0].N != 4 {
		t.Errorf("after restore: %+v", hours)
	}
}
