package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"
)

// ------------------------------------------------------------------ security exceptions

// SecurityException lets requests that match an expression skip named checks (ADR-010):
// exceptions are not ordered, every matching one applies (their skips are unioned with
// those of skip rules), and they never skip bans, block rules, evasion results or the
// gateway's own budgets. See validate.SecurityException and internal/detections.
type SecurityException struct {
	ID      int64  `json:"id"`
	UID     string `json:"uid"` // stable public id (audit target exception:<uid>)
	Name    string `json:"name"`
	Reason  string `json:"reason"` // why it exists (required)
	Enabled bool   `json:"enabled"`
	// "all" (every proxy host) or "hosts" (HostIDs). A "hosts" exception whose hosts were
	// all deleted applies nowhere (Orphaned).
	Scope   string     `json:"scope"`
	HostIDs []int64    `json:"host_ids"`
	Match   Expression `json:"match"`
	Skips   []string   `json:"skips"`
	// ReviewAt: when someone should look at it again (shown, nothing happens);
	// ExpiresAt: when it stops applying (the gateway also checks it).
	ReviewAt  *time.Time      `json:"review_at"`
	ExpiresAt *time.Time      `json:"expires_at"`
	Origin    json.RawMessage `json:"origin"` // {"kind":"manual"} …
	CreatedBy *int64          `json:"created_by"`
	UpdatedBy *int64          `json:"updated_by"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// DefaultOrigin is the origin of exceptions created by hand.
var DefaultOrigin = json.RawMessage(`{"kind":"manual"}`)

// Expired reports whether the exception has stopped applying at t.
func (e *SecurityException) Expired(t time.Time) bool {
	return e.ExpiresAt != nil && !e.ExpiresAt.After(t)
}

const excCols = `id, uid, name, reason, enabled, scope, match, skips, review_at, expires_at, origin,
	created_by, updated_by, created_at, updated_at`

func scanException(sc interface{ Scan(...any) error }) (SecurityException, error) {
	var e SecurityException
	var en int
	var match, skips, origin string
	var review, expires sql.NullTime
	var cby, uby sql.NullInt64
	if err := sc.Scan(&e.ID, &e.UID, &e.Name, &e.Reason, &en, &e.Scope, &match, &skips, &review, &expires, &origin,
		&cby, &uby, &e.CreatedAt, &e.UpdatedAt); err != nil {
		return e, err
	}
	e.Enabled = en == 1
	_ = json.Unmarshal([]byte(match), &e.Match)
	if e.Match.Groups == nil {
		e.Match.Groups = [][]Condition{}
	}
	_ = json.Unmarshal([]byte(skips), &e.Skips)
	if e.Skips == nil {
		e.Skips = []string{}
	}
	if review.Valid {
		t := review.Time.UTC()
		e.ReviewAt = &t
	}
	if expires.Valid {
		t := expires.Time.UTC()
		e.ExpiresAt = &t
	}
	e.Origin = json.RawMessage(origin)
	if !json.Valid(e.Origin) {
		e.Origin = DefaultOrigin
	}
	if cby.Valid {
		e.CreatedBy = &cby.Int64
	}
	if uby.Valid {
		e.UpdatedBy = &uby.Int64
	}
	e.CreatedAt, e.UpdatedAt = e.CreatedAt.UTC(), e.UpdatedAt.UTC()
	e.HostIDs = []int64{}
	return e, nil
}

// ListSecurityExceptions returns every exception, oldest first, with its hosts.
func (s *Store) ListSecurityExceptions(ctx context.Context) ([]SecurityException, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT `+excCols+` FROM security_exceptions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	out := []SecurityException{}
	for rows.Next() {
		e, err := scanException(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	hrows, err := s.q.QueryContext(ctx, `SELECT exception_id, host_id FROM security_exception_hosts ORDER BY host_id`)
	if err != nil {
		return nil, err
	}
	defer hrows.Close()
	idx := map[int64]int{}
	for i := range out {
		idx[out[i].ID] = i
	}
	for hrows.Next() {
		var eid, hid int64
		if err := hrows.Scan(&eid, &hid); err != nil {
			return nil, err
		}
		if i, ok := idx[eid]; ok {
			out[i].HostIDs = append(out[i].HostIDs, hid)
		}
	}
	return out, hrows.Err()
}

// SecurityExceptionByID returns one exception with its hosts.
func (s *Store) SecurityExceptionByID(ctx context.Context, id int64) (*SecurityException, error) {
	e, err := scanException(s.q.QueryRowContext(ctx, `SELECT `+excCols+` FROM security_exceptions WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.q.QueryContext(ctx, `SELECT host_id FROM security_exception_hosts WHERE exception_id = ? ORDER BY host_id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var h int64
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		e.HostIDs = append(e.HostIDs, h)
	}
	return &e, rows.Err()
}

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Truncate(time.Second)
}

func nullInt(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

func newUID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "exc_" + hex.EncodeToString(b)
}

// SaveSecurityException inserts (ID 0) or updates an exception and its hosts. Times are
// stored in UTC; CreatedBy is kept on update.
func (s *Store) SaveSecurityException(ctx context.Context, e *SecurityException) error {
	return s.WithTx(ctx, func(tx *Store) error { return tx.saveSecurityException(ctx, e) })
}

func (s *Store) saveSecurityException(ctx context.Context, e *SecurityException) error {
	if e.Skips == nil {
		e.Skips = []string{}
	}
	if e.Match.Groups == nil {
		e.Match.Groups = [][]Condition{}
	}
	if len(e.Origin) == 0 || !json.Valid(e.Origin) {
		e.Origin = DefaultOrigin
	}
	if e.ReviewAt != nil {
		t := e.ReviewAt.UTC().Truncate(time.Second)
		e.ReviewAt = &t
	}
	if e.ExpiresAt != nil {
		t := e.ExpiresAt.UTC().Truncate(time.Second)
		e.ExpiresAt = &t
	}
	t := now()
	if e.ID == 0 {
		if e.UID == "" {
			e.UID = newUID()
		}
		res, err := s.q.ExecContext(ctx, `INSERT INTO security_exceptions(uid, name, reason, enabled, scope, match, skips,
			review_at, expires_at, origin, created_by, updated_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			e.UID, e.Name, e.Reason, b2i(e.Enabled), e.Scope, toJSON(e.Match), toJSON(e.Skips), nullTime(e.ReviewAt), nullTime(e.ExpiresAt),
			string(e.Origin), nullInt(e.CreatedBy), nullInt(e.UpdatedBy), t, t)
		if err != nil {
			return err
		}
		e.ID, _ = res.LastInsertId()
		e.CreatedAt = t
	} else {
		res, err := s.q.ExecContext(ctx, `UPDATE security_exceptions SET name=?, reason=?, enabled=?, scope=?, match=?, skips=?,
			review_at=?, expires_at=?, origin=?, updated_by=?, updated_at=? WHERE id=?`,
			e.Name, e.Reason, b2i(e.Enabled), e.Scope, toJSON(e.Match), toJSON(e.Skips), nullTime(e.ReviewAt), nullTime(e.ExpiresAt),
			string(e.Origin), nullInt(e.UpdatedBy), t, e.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
	}
	e.UpdatedAt = t
	if _, err := s.q.ExecContext(ctx, `DELETE FROM security_exception_hosts WHERE exception_id = ?`, e.ID); err != nil {
		return err
	}
	if e.Scope == "hosts" {
		for _, h := range e.HostIDs {
			if _, err := s.q.ExecContext(ctx, `INSERT INTO security_exception_hosts(exception_id, host_id) VALUES (?,?)`, e.ID, h); err != nil {
				return err
			}
		}
	}
	return nil
}

// SetSecurityExceptionEnabled switches an exception on or off.
func (s *Store) SetSecurityExceptionEnabled(ctx context.Context, id int64, enabled bool, by *int64) error {
	res, err := s.q.ExecContext(ctx, `UPDATE security_exceptions SET enabled=?, updated_by=?, updated_at=? WHERE id=?`,
		b2i(enabled), nullInt(by), now(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SecurityExceptionUIDs returns the uid of every exception by id. The id is reused when
// the database is replaced (a restored backup); the uid is not.
func (s *Store) SecurityExceptionUIDs(ctx context.Context) (map[int64]string, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT id, uid FROM security_exceptions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var uid string
		if err := rows.Scan(&id, &uid); err != nil {
			return nil, err
		}
		out[id] = uid
	}
	return out, rows.Err()
}

// DeleteSecurityException removes an exception (its host links go with it).
func (s *Store) DeleteSecurityException(ctx context.Context, id int64) error {
	res, err := s.q.ExecContext(ctx, `DELETE FROM security_exceptions WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// NextSecurityExceptionExpiry returns the earliest expiry after t of an enabled
// exception, or nil: the configuration is rendered again then, so an expired exception
// leaves rules.json (the gateway stops applying it at that time by itself).
func (s *Store) NextSecurityExceptionExpiry(ctx context.Context, t time.Time) (*time.Time, error) {
	var next sql.NullTime
	// ORDER BY … LIMIT 1, not MIN(): SQLite returns an aggregate as text, not a time
	err := s.q.QueryRowContext(ctx, `SELECT expires_at FROM security_exceptions WHERE enabled = 1 AND expires_at IS NOT NULL AND expires_at > ?
		ORDER BY expires_at LIMIT 1`, t.UTC()).Scan(&next)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !next.Valid {
		return nil, nil
	}
	n := next.Time.UTC()
	return &n, nil
}

// exceptionListUsage counts, per IP list id, the exceptions whose conditions reference it.
func exceptionListUsage(list []SecurityException) map[int64]int {
	out := map[int64]int{}
	for _, e := range list {
		seen := map[int64]bool{}
		for _, g := range e.Match.Groups {
			for _, c := range g {
				for _, v := range c.Value {
					if id, ok := ListRef(v); ok && !seen[id] {
						seen[id] = true
						out[id]++
					}
				}
			}
		}
	}
	return out
}
