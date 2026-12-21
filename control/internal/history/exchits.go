package history

import (
	"context"
	"database/sql"
	"log/slog"
	"strconv"
	"time"

	"corvus/control/internal/traffic"
)

// Security exception hits (ADR-010 M2).
//
//	exception_hits  (exception_id, ts, n)  requests that used the exception in the hour
//	                                       starting at ts; kept as long as the statistics
//	                                       (stats_days) and at most maxExceptionHitRows rows
//	exception_seen  (exception_id, last, uid)  time of the last hit and the uid of the
//	                                       exception counted; one row per exception, kept
//	                                       until the exception is deleted
//	history_meta    (k, v)                 "exception_hits_since": counting has run without
//	                                       a gap since then; "exception_hits_beat": when it
//	                                       was last known to run
//
// The collector counts (traffic.Collector.ExceptionHits, the last 24 hours in memory);
// flush stores the hours that changed, Restore loads the last 24 hours back. Rows of
// exceptions that no longer exist are removed when one is deleted (ForgetException) and
// by the hourly cleanup.
//
// The counters are keyed by the numeric id, and traffic.db is not part of a backup: after
// a restore the same id can be another exception. The uid tells them apart
// (reconcileExceptionHits): counters whose uid is not that of the exception are removed.
//
// "Not used for 30 days" is only true when hits were counted for those 30 days. Hits are
// not counted while corvus-control is down or runs without the history database, so
// "since" moves to now when counting was interrupted for longer than maxCountingGap, and
// when a backup was restored (the exceptions then come from elsewhere).

// maxExceptionHitRows is the hard cap of exception_hits (the oldest hours go first).
// A row with its index entry takes about 27 bytes, so the table stays under about 30 MB.
const maxExceptionHitRows = 1000000

// ExceptionSeriesDays is the span of ExceptionSeries.
const ExceptionSeriesDays = 7

// StaleAfter is how long an exception goes unused before it is reported as stale.
const StaleAfter = 30 * 24 * time.Hour

// maxCountingGap is the longest interruption of counting that leaves "since" as it is.
// A restart or an upgrade takes seconds to minutes.
const maxCountingGap = time.Hour

// countingBeatEvery is how often the heartbeat is written.
const countingBeatEvery = 5 * time.Minute

// capExceptionHits removes the hours older than the hour of the row at the given offset
// from the newest (hours of that hour stay, so the table may exceed the cap by one hour
// of every exception).
const capExceptionHits = `DELETE FROM exception_hits WHERE ts < (SELECT ts FROM exception_hits ORDER BY ts DESC LIMIT 1 OFFSET ?)`

var exceptionSchema = []string{
	`CREATE TABLE IF NOT EXISTS exception_hits (exception_id INTEGER NOT NULL, ts INTEGER NOT NULL, n INTEGER NOT NULL,
		PRIMARY KEY (exception_id, ts)) WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS exception_hits_ts ON exception_hits(ts)`,
	`CREATE TABLE IF NOT EXISTS exception_seen (exception_id INTEGER PRIMARY KEY, last REAL NOT NULL, uid TEXT NOT NULL DEFAULT '')`,
	`CREATE TABLE IF NOT EXISTS history_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)`,
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func setHistoryMeta(ctx context.Context, db execer, k string, v int64) error {
	_, err := db.ExecContext(ctx, `INSERT INTO history_meta(k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, k, strconv.FormatInt(v, 10))
	return err
}

func historyMeta(ctx context.Context, db *sql.DB, k string) int64 {
	var v string
	if db.QueryRowContext(ctx, `SELECT v FROM history_meta WHERE k = ?`, k).Scan(&v) != nil {
		return 0
	}
	n, _ := strconv.ParseInt(v, 10, 64)
	return n
}

// initExceptionHits reads when counting began. It begins now on the first start, when
// the stored time cannot be trusted (unreadable, or in the future: the clock was set
// back) and when counting was interrupted for longer than maxCountingGap: corvus-control
// was down, or ran without the history database, while the gateway served requests.
func (s *Service) initExceptionHits(ctx context.Context, db *sql.DB, now time.Time) error {
	n := now.Unix()
	since, beat := historyMeta(ctx, db, "exception_hits_since"), historyMeta(ctx, db, "exception_hits_beat")
	if beat > n {
		beat = n // the last flush of a shutdown is stamped a little ahead
	}
	if since <= 0 || since > n || beat <= 0 || n-beat > int64(maxCountingGap/time.Second) {
		if since > 0 && since <= n {
			slog.Info("security exception hits were not counted for a while; unused exceptions are reported again after 30 days",
				"last_counted", time.Unix(beat, 0).UTC())
		}
		since = n
		if err := setHistoryMeta(ctx, db, "exception_hits_since", since); err != nil {
			return err
		}
	}
	if err := setHistoryMeta(ctx, db, "exception_hits_beat", n); err != nil {
		return err
	}
	s.excSince.Store(since)
	s.excBeat = n
	return nil
}

// ExceptionHitsSince is the time since which exception hits have been counted without
// an interruption on this installation: a "no hits" before it says nothing.
func (s *Service) ExceptionHitsSince() time.Time {
	return time.Unix(s.excSince.Load(), 0).UTC()
}

// restartExceptionCounting makes now the time counting began. Caller holds s.mu or runs
// before Run.
func (s *Service) restartExceptionCounting(ctx context.Context, now time.Time) {
	if err := setHistoryMeta(ctx, s.db, "exception_hits_since", now.Unix()); err != nil {
		slog.Warn("store the start of security exception counting", "err", err)
	}
	s.excSince.Store(now.Unix())
}

// reconcileExceptionHits removes the counters that do not belong to an existing
// exception: its id is gone, or the id is now another exception (the uid differs, which
// happens when a backup was restored). Rows written before the uid was known get it.
// Caller holds s.mu or runs before Run.
func (s *Service) reconcileExceptionHits(ctx context.Context) {
	uids, err := s.Store.SecurityExceptionUIDs(ctx)
	if err != nil {
		return // keep everything rather than drop the counters of exceptions that exist
	}
	seen := map[int64]string{}
	if rs, err := s.db.QueryContext(ctx, `SELECT exception_id, uid FROM exception_seen`); err == nil {
		for rs.Next() {
			var id int64
			var uid string
			if rs.Scan(&id, &uid) == nil {
				seen[id] = uid
			}
		}
		rs.Close()
	}
	drop := map[int64]bool{}
	for id, uid := range seen {
		cur, ok := uids[id]
		switch {
		case !ok, uid != "" && uid != cur:
			drop[id] = true
		case uid == "":
			_, _ = s.db.ExecContext(ctx, `UPDATE exception_seen SET uid = ? WHERE exception_id = ?`, cur, id)
		}
	}
	// hours of an id that does not exist (written without a row in exception_seen)
	if rs, err := s.db.QueryContext(ctx, `SELECT DISTINCT exception_id FROM exception_hits`); err == nil {
		for rs.Next() {
			var id int64
			if rs.Scan(&id) == nil {
				if _, ok := uids[id]; !ok {
					drop[id] = true
				}
			}
		}
		rs.Close()
	}
	for id := range drop {
		s.Collector.ForgetException(id)
		for _, table := range []string{"exception_hits", "exception_seen"} {
			_, _ = s.db.ExecContext(ctx, `DELETE FROM `+table+` WHERE exception_id = ?`, id)
		}
	}
	s.Collector.KeepExceptions(func(id int64) bool { _, ok := uids[id]; return ok })
}

// restoreExceptionHits loads the last 24 hours and the last hit times into the
// collector, after removing the counters that belong to other exceptions.
func (s *Service) restoreExceptionHits(ctx context.Context, now time.Time) int {
	if s.ConfigRestored {
		// the exceptions come from a backup: what was counted here says nothing about them
		s.restartExceptionCounting(ctx, now)
	}
	s.reconcileExceptionHits(ctx)
	var hours []traffic.ExceptionHour
	if rs, err := s.db.QueryContext(ctx, `SELECT exception_id, ts, n FROM exception_hits WHERE ts >= ?`, traffic.ExceptionWindowStart(now)); err == nil {
		for rs.Next() {
			var h traffic.ExceptionHour
			if rs.Scan(&h.ID, &h.Start, &h.N) == nil {
				hours = append(hours, h)
			}
		}
		rs.Close()
	}
	last := map[int64]float64{}
	if rs, err := s.db.QueryContext(ctx, `SELECT exception_id, last FROM exception_seen`); err == nil {
		for rs.Next() {
			var id int64
			var t float64
			if rs.Scan(&id, &t) == nil {
				last[id] = t
			}
		}
		rs.Close()
	}
	s.Collector.RestoreExceptionHits(hours, last, now)
	return len(hours)
}

// flushExceptionHits stores the hours and last hit times that changed since the last
// flush and the heartbeat of counting, inside the flush transaction. The returned
// function is called once the transaction is committed.
func (s *Service) flushExceptionHits(ctx context.Context, tx *sql.Tx, now time.Time) (func(), error) {
	hours, last, seq := s.Collector.ExceptionHitsAfter(s.excSeq)
	for _, h := range hours {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exception_hits(exception_id, ts, n) VALUES (?,?,?)
			ON CONFLICT(exception_id, ts) DO UPDATE SET n = excluded.n`, h.ID, h.Start, h.N); err != nil {
			return nil, err
		}
	}
	var uids map[int64]string
	if len(last) > 0 {
		// without the uids the rows are written without one; the cleanup fills it in
		uids, _ = s.Store.SecurityExceptionUIDs(ctx)
	}
	for id, t := range last {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exception_seen(exception_id, last, uid) VALUES (?,?,?)
			ON CONFLICT(exception_id) DO UPDATE SET last = max(last, excluded.last),
				uid = CASE WHEN excluded.uid != '' THEN excluded.uid ELSE uid END`, id, t, uids[id]); err != nil {
			return nil, err
		}
	}
	// The heartbeat. A flush that comes more than maxCountingGap after the last one
	// (flushes failed, or the process was stopped for that long) restarts the 30 days as
	// well, although the collector may have kept the hits: the hint errs towards silence.
	n := now.Unix()
	if wall := time.Now().Unix(); n > wall {
		n = wall // the last flush of a shutdown is stamped ahead
	}
	beat, since := s.excBeat, int64(0)
	switch {
	case n-beat > int64(maxCountingGap/time.Second):
		beat, since = n, n
	case n-beat >= int64(countingBeatEvery/time.Second):
		beat = n
	}
	if beat != s.excBeat {
		if err := setHistoryMeta(ctx, tx, "exception_hits_beat", beat); err != nil {
			return nil, err
		}
	}
	if since != 0 {
		if err := setHistoryMeta(ctx, tx, "exception_hits_since", since); err != nil {
			return nil, err
		}
	}
	return func() {
		s.excSeq, s.excBeat = seq, beat
		if since != 0 {
			s.excSince.Store(since)
		}
	}, nil
}

// cleanupExceptionHits applies the retention and the row cap, and removes the counters
// of exceptions that no longer exist. Caller holds s.mu.
func (s *Service) cleanupExceptionHits(ctx context.Context, statsCut int64) {
	_, _ = s.db.ExecContext(ctx, `DELETE FROM exception_hits WHERE ts < ?`, statsCut)
	_, _ = s.db.ExecContext(ctx, capExceptionHits, maxExceptionHitRows)
	s.reconcileExceptionHits(ctx)
}

// ForgetException removes the counters of a deleted exception. A request of the deleted
// exception that is still on its way is counted again and removed by the next cleanup.
func (s *Service) ForgetException(ctx context.Context, id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Collector.ForgetException(id)
	for _, table := range []string{"exception_hits", "exception_seen"} {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM `+table+` WHERE exception_id = ?`, id); err != nil {
			slog.Warn("remove security exception counters", "id", id, "err", err)
		}
	}
}

// ExceptionPoint is one hour of ExceptionSeries.
type ExceptionPoint struct {
	T int64 `json:"t"` // start of the hour, Unix seconds
	N int64 `json:"n"`
}

// ExceptionSeries returns the hits of an exception per hour for the last
// ExceptionSeriesDays days, oldest first, every hour present (the last one is the
// current, unfinished hour), and the time of its last hit. The last 24 hours come from
// the collector, so hits not stored yet are included.
func (s *Service) ExceptionSeries(ctx context.Context, id int64, now time.Time) ([]ExceptionPoint, *time.Time, error) {
	const hours = ExceptionSeriesDays * 24
	end := now.Unix() - now.Unix()%3600
	first := end - (hours-1)*3600
	out := make([]ExceptionPoint, hours)
	for i := range out {
		out[i].T = first + int64(i)*3600
	}
	rs, err := s.db.QueryContext(ctx, `SELECT ts, n FROM exception_hits WHERE exception_id = ? AND ts >= ?`, id, first)
	if err != nil {
		return nil, nil, err
	}
	for rs.Next() {
		var ts, n int64
		if rs.Scan(&ts, &n) == nil && ts >= first && ts <= end && ts%3600 == 0 {
			out[(ts-first)/3600].N = n
		}
	}
	if err := rs.Err(); err != nil {
		rs.Close()
		return nil, nil, err
	}
	rs.Close()
	live, last := s.Collector.ExceptionHours(id, now)
	for ts, n := range live {
		if ts >= first && ts <= end && n > out[(ts-first)/3600].N {
			out[(ts-first)/3600].N = n
		}
	}
	return out, last, nil
}
