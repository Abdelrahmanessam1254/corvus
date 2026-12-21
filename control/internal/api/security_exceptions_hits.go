package api

import (
	"context"
	"net/http"
	"time"

	"corvus/control/internal/history"
	"corvus/control/internal/store"
	"corvus/control/internal/traffic"
)

// ------------------------------------------------------------------ security exception hits
//
// How often each exception was used (ADR-010 M2). The collector counts from the access
// log field the gateway already writes (traffic.Collector.ExceptionHits); the history
// database keeps the hours (history.Service.ExceptionSeries). Without the history
// database nothing is reported: a count that restarts from zero with every restart
// would read as "unused".

// excHits is the hit state the exception views are filled from.
type excHits struct {
	counted bool // false: hits are not counted, report null
	since   time.Time
	hits    map[int64]traffic.ExceptionHit
}

func (s *Server) exceptionHits(now time.Time) excHits {
	if s.History == nil || s.Traffic == nil {
		return excHits{}
	}
	return excHits{counted: true, since: s.History.ExceptionHitsSince(), hits: s.Traffic.ExceptionHits(now)}
}

// exceptionStale: an enabled exception that still applies, was created and last changed
// more than 30 days ago, and was not used in the last 30 days, on an installation that
// has counted hits for at least that long.
func exceptionStale(v *exceptionView, since time.Time, last *time.Time, now time.Time) bool {
	cut := now.Add(-history.StaleAfter)
	if !v.Enabled || v.Expired || v.Orphaned {
		return false
	}
	if v.CreatedAt.After(cut) || v.UpdatedAt.After(cut) || since.After(cut) {
		return false
	}
	return last == nil || last.Before(cut)
}

func (h excHits) fill(v *exceptionView, now time.Time) {
	if !h.counted {
		return
	}
	hit := h.hits[v.ID]
	n := hit.Hits24h
	v.Hits24h, v.LastHitAt = &n, hit.Last
	v.Stale = exceptionStale(v, h.since, hit.Last, now)
}

// exceptionView is viewException with the hit fields.
func (s *Server) exceptionView(e store.SecurityException) exceptionView {
	now := time.Now()
	v := viewException(e, now)
	s.exceptionHits(now).fill(&v, now)
	return v
}

// forgetExceptionHits removes the counters of a deleted exception.
func (s *Server) forgetExceptionHits(id int64) {
	switch {
	case s.History != nil:
		s.History.ForgetException(context.Background(), id)
	case s.Traffic != nil:
		s.Traffic.ForgetException(id)
	}
}

// securityExceptionHits: GET /api/security-exceptions/{id}/hits. The hits of one
// exception per hour for the last 7 days.
func (s *Server) securityExceptionHits(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	e, err := s.Store.SecurityExceptionByID(r.Context(), id)
	if err != nil {
		fail(w, err)
		return
	}
	now := time.Now()
	out := map[string]any{"counted": false, "since": nil, "step": 3600, "hits_24h": nil, "hits_7d": nil,
		"last_hit_at": nil, "stale": false, "stale_after_days": int(history.StaleAfter / (24 * time.Hour)), "hours": []history.ExceptionPoint{}}
	h := s.exceptionHits(now)
	if !h.counted {
		writeJSON(w, 200, out)
		return
	}
	hours, _, err := s.History.ExceptionSeries(r.Context(), id, now)
	if err != nil {
		fail(w, err)
		return
	}
	v := s.exceptionView(*e)
	var week int64
	for _, p := range hours {
		week += p.N
	}
	out["counted"], out["since"], out["hours"] = true, h.since, hours
	out["hits_24h"], out["hits_7d"], out["last_hit_at"], out["stale"] = v.Hits24h, week, v.LastHitAt, v.Stale
	writeJSON(w, 200, out)
}
