package traffic

import (
	"strings"
	"time"
)

// Security exception activity (ADR-010 M2): how often each exception was used, per hour.
//
// The gateway already logs what a request used in $corvus_exc ("<flags>:<entries>",
// entries "<source>><skip>" joined by ";", see gateway/lua/corvus/exceptions.lua); a
// source that is a number is an exception id ("r<id>" is a skip rule). Nothing is added
// to the request path: the counters are read from that field here.
//
// A request counts once for every exception it names. An exception is named when one of
// its skips was the reason a check was left out for the request, so an exception whose
// scope matches but whose check would not have acted is not a hit. The field is cut at
// 128 bytes ("+<n>" entries left out): exceptions beyond the cut are not counted for
// that request.
//
// Memory is bounded: the last 24 hours per exception (the ring below) for at most
// maxExcStats ids. internal/history stores the hours (table exception_hits) and loads
// them back at start.

// maxExcStats bounds the exception ids tracked (validate.MaxExceptions is 500; ids of
// deleted exceptions are dropped by ForgetException and KeepExceptions).
const maxExcStats = 1024

// maxExcPerRecord bounds the distinct exception ids read from one record (the field
// holds at most about 40 entries).
const maxExcPerRecord = 16

type excHour struct {
	start int64
	n     int64
	seq   int64 // c.excSeq at the last change, for ExceptionHitsAfter
}

type excStat struct {
	hours   [24]excHour
	last    float64
	lastSeq int64
}

// ExceptionHit is an exception's activity over the last 24 hours.
type ExceptionHit struct {
	Hits24h int64
	Last    *time.Time
}

// ExceptionHour is the number of requests that used an exception in the hour starting at
// Start (Unix seconds).
type ExceptionHour struct {
	ID    int64
	Start int64
	N     int64
}

// ExceptionIDs returns the distinct exception ids named in a $corvus_exc value, in
// order (at most maxExcPerRecord).
func ExceptionIDs(exc string) []int64 {
	var buf [maxExcPerRecord]int64
	n := excIDs(exc, &buf)
	if n == 0 {
		return nil
	}
	return append([]int64(nil), buf[:n]...)
}

// excIDs writes the distinct exception ids of exc into out and returns their number.
func excIDs(exc string, out *[maxExcPerRecord]int64) int {
	_, entries, ok := strings.Cut(exc, ":")
	if !ok {
		return 0
	}
	n := 0
	for entries != "" && n < len(out) {
		var e string
		e, entries, _ = strings.Cut(entries, ";")
		src, _, ok := strings.Cut(e, ">")
		if !ok || src == "" || len(src) > 18 {
			continue
		}
		var id int64
		for i := 0; i < len(src); i++ {
			if src[i] < '0' || src[i] > '9' {
				id = -1
				break
			}
			id = id*10 + int64(src[i]-'0')
		}
		if id <= 0 {
			continue
		}
		dup := false
		for i := 0; i < n; i++ {
			if out[i] == id {
				dup = true
				break
			}
		}
		if !dup {
			out[n] = id
			n++
		}
	}
	return n
}

// addExc counts the exceptions a request used; caller holds c.mu.
func (c *Collector) addExc(r *Record) {
	var ids [maxExcPerRecord]int64
	n := excIDs(r.EXC, &ids)
	if n == 0 {
		return
	}
	ts := int64(r.T)
	start := ts - ts%3600
	for _, id := range ids[:n] {
		st := c.excStat(id)
		if st == nil {
			continue
		}
		c.excSeq++
		h := &st.hours[(ts/3600)%24]
		if h.start != start {
			*h = excHour{start: start}
		}
		h.n++
		h.seq = c.excSeq
		if r.T > st.last {
			st.last, st.lastSeq = r.T, c.excSeq
		}
	}
}

// excStat returns the counters of an exception, or nil when maxExcStats other ids are
// tracked already; caller holds c.mu.
func (c *Collector) excStat(id int64) *excStat {
	st := c.excStats[id]
	if st == nil {
		if len(c.excStats) >= maxExcStats {
			return nil
		}
		if c.excStats == nil {
			c.excStats = map[int64]*excStat{}
		}
		st = &excStat{}
		c.excStats[id] = st
	}
	return st
}

// ExceptionWindowStart is the start of the oldest hour of the "last 24 hours" of the
// exception counters at now: the current, unfinished hour and the 23 before it. Every
// reader uses it, so the list, the series and a restart agree. (The ring slot of the
// current hour still holds the hour that began 24 hours earlier until the first hit of
// the current hour: that hour is outside the window.)
func ExceptionWindowStart(now time.Time) int64 {
	n := now.Unix()
	return n - n%3600 - 23*3600
}

func excLast(v float64) *time.Time {
	if v <= 0 {
		return nil
	}
	t := time.UnixMilli(int64(v * 1000)).UTC()
	return &t
}

// ExceptionHits returns per-exception hits in the last 24 hours (the current hour and
// the 23 before it, ExceptionWindowStart) and the last hit time.
func (c *Collector) ExceptionHits(now time.Time) map[int64]ExceptionHit {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[int64]ExceptionHit, len(c.excStats))
	first := ExceptionWindowStart(now)
	for id, st := range c.excStats {
		var h ExceptionHit
		for _, b := range st.hours {
			if b.start >= first && b.start <= now.Unix() {
				h.Hits24h += b.n
			}
		}
		h.Last = excLast(st.last)
		out[id] = h
	}
	return out
}

// ExceptionHours returns the hours of the last 24 in which an exception was used (hour
// start → requests), and its last hit time.
func (c *Collector) ExceptionHours(id int64, now time.Time) (map[int64]int64, *time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[int64]int64{}
	st := c.excStats[id]
	if st == nil {
		return out, nil
	}
	first := ExceptionWindowStart(now)
	for _, b := range st.hours {
		if b.n > 0 && b.start >= first && b.start <= now.Unix() {
			out[b.start] = b.n
		}
	}
	return out, excLast(st.last)
}

// ExceptionHitsAfter returns the hours and last hit times that changed after sequence
// number seq, with the highest sequence number seen. The hour counts are totals, not
// differences: storing one twice is harmless.
func (c *Collector) ExceptionHitsAfter(seq int64) (hours []ExceptionHour, last map[int64]float64, max int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	max = seq
	last = map[int64]float64{}
	for id, st := range c.excStats {
		for _, b := range st.hours {
			if b.seq > seq {
				hours = append(hours, ExceptionHour{ID: id, Start: b.start, N: b.n})
				if b.seq > max {
					max = b.seq
				}
			}
		}
		if st.lastSeq > seq {
			last[id] = st.last
			if st.lastSeq > max {
				max = st.lastSeq
			}
		}
	}
	return hours, last, max
}

// RestoreExceptionHits loads stored hours (only those of the last 24 hours are kept) and
// last hit times. Call before the collector receives requests.
func (c *Collector) RestoreExceptionHits(hours []ExceptionHour, last map[int64]float64, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	first := ExceptionWindowStart(now)
	for _, r := range hours {
		if r.ID <= 0 || r.N <= 0 || r.Start < first || r.Start > now.Unix() || r.Start%3600 != 0 {
			continue
		}
		st := c.excStat(r.ID)
		if st == nil {
			continue
		}
		h := &st.hours[(r.Start/3600)%24]
		if h.start != r.Start {
			*h = excHour{start: r.Start}
		}
		if r.N > h.n {
			h.n = r.N
		}
	}
	for id, t := range last {
		if id <= 0 {
			continue
		}
		if st := c.excStat(id); st != nil && t > st.last {
			st.last = t
		}
	}
}

// ForgetException drops the counters of an exception (it was deleted).
func (c *Collector) ForgetException(id int64) {
	c.mu.Lock()
	delete(c.excStats, id)
	c.mu.Unlock()
}

// KeepExceptions drops the counters of every exception for which keep is false and
// returns the ids dropped.
func (c *Collector) KeepExceptions(keep func(id int64) bool) []int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	var gone []int64
	for id := range c.excStats {
		if !keep(id) {
			delete(c.excStats, id)
			gone = append(gone, id)
		}
	}
	return gone
}
