// Package store is the Corvus configuration database (SQLite by default).
package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"corvus/control/internal/hints"
)

//go:embed migrations/*.sql
var migrations embed.FS

var ErrNotFound = errors.New("not found")

type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Store is bound either to the database or to an open transaction (see WithTx).
type Store struct {
	db      *sql.DB
	rdb     *sql.DB // SQLite read pool (nil: reads use db); see routedQuerier
	q       querier
	tx      bool
	dialect string
}

// readPoolSize is the number of SQLite connections used for plain reads.
const readPoolSize = 4

// Open opens (and creates/migrates) the configuration database. target is either
// a SQLite file path or a PostgreSQL URL (postgres://user:pass@host/db).
func Open(target string) (*Store, error) {
	s := &Store{dialect: SQLite}
	var db *sql.DB
	var err error
	if strings.HasPrefix(target, "postgres://") || strings.HasPrefix(target, "postgresql://") {
		s.dialect = Postgres
		if db, err = sql.Open("pgx", target); err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(10)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := db.PingContext(ctx); err != nil {
			db.Close()
			return nil, fmt.Errorf("connect to PostgreSQL: %w", err)
		}
	} else {
		dsn := "file:" + target + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
		if db, err = sql.Open("sqlite", dsn); err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(1) // SQLite: one writer connection serializes all writes
	}
	s.db = db
	s.q = s.wrap(db)
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	if s.dialect == SQLite && fileTarget(target) {
		// Reads get their own pool so they never wait for the writer connection, which a
		// deploy holds for its whole transaction (render, openresty -t, reload). In WAL mode
		// a reader sees the last committed state and is not blocked by an open write
		// transaction. Opened after the migrations, so readers see the final schema.
		rdb, err := sql.Open("sqlite", "file:"+target+"?_pragma=busy_timeout(5000)&_pragma=query_only(1)")
		if err == nil {
			rdb.SetMaxOpenConns(readPoolSize)
			rdb.SetMaxIdleConns(readPoolSize)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err = rdb.PingContext(ctx)
			cancel()
			if err != nil {
				rdb.Close()
			}
		}
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("open read connections: %w", err)
		}
		s.rdb = rdb
		s.q = routedQuerier{w: db, r: rdb}
	}
	return s, nil
}

// fileTarget reports whether a SQLite target is a file a second connection pool can share
// (an in-memory database is private to its connection).
func fileTarget(target string) bool {
	t := strings.ToLower(target)
	return t != "" && t != ":memory:" && !strings.HasPrefix(t, "file::memory:") && !strings.Contains(t, "mode=memory")
}

func (s *Store) Close() error {
	var err error
	if s.rdb != nil {
		err = s.rdb.Close()
	}
	return errors.Join(err, s.db.Close())
}

// WithTx runs fn with a Store bound to a single transaction; fn's error rolls it back.
func (s *Store) WithTx(ctx context.Context, fn func(tx *Store) error) error {
	if s.tx {
		return fn(s)
	}
	t, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(&Store{db: s.db, q: s.wrap(t), tx: true, dialect: s.dialect}); err != nil {
		t.Rollback()
		return err
	}
	return t.Commit()
}

// routedQuerier sends plain reads to the SQLite read pool and everything else (Exec,
// statements with RETURNING, PRAGMAs, ...) to the single writer connection. Writes made
// outside a transaction are committed when they return, so a following read sees them;
// inside WithTx every statement stays on the transaction.
type routedQuerier struct{ w, r *sql.DB }

func (q routedQuerier) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return q.w.ExecContext(ctx, query, args...)
}

func (q routedQuerier) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if readOnlySQL(query) {
		return q.r.QueryContext(ctx, query, args...)
	}
	return q.w.QueryContext(ctx, query, args...)
}

func (q routedQuerier) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	if readOnlySQL(query) {
		return q.r.QueryRowContext(ctx, query, args...)
	}
	return q.w.QueryRowContext(ctx, query, args...)
}

// readOnlySQL reports whether query is a plain read: a SELECT, or a WITH … SELECT that
// does not mention a writing keyword anywhere (conservative: when in doubt, the writer).
func readOnlySQL(query string) bool {
	q := skipSQLSpace(query)
	end := 0
	for end < len(q) && (q[end] >= 'a' && q[end] <= 'z' || q[end] >= 'A' && q[end] <= 'Z') {
		end++
	}
	switch strings.ToUpper(q[:end]) {
	case "SELECT":
		return !hasSQLWord(q, "RETURNING")
	case "WITH":
		for _, w := range []string{"INSERT", "UPDATE", "DELETE", "REPLACE", "RETURNING"} {
			if hasSQLWord(q, w) {
				return false
			}
		}
		return true
	}
	return false
}

// skipSQLSpace drops leading whitespace and comments.
func skipSQLSpace(q string) string {
	for {
		q = strings.TrimLeft(q, " \t\r\n\f\v")
		switch {
		case strings.HasPrefix(q, "--"):
			i := strings.IndexByte(q, '\n')
			if i < 0 {
				return ""
			}
			q = q[i+1:]
		case strings.HasPrefix(q, "/*"):
			i := strings.Index(q[2:], "*/")
			if i < 0 {
				return ""
			}
			q = q[i+4:]
		default:
			return q
		}
	}
}

// hasSQLWord reports whether word (upper case) occurs in q as a whole word, ignoring case.
func hasSQLWord(q, word string) bool {
	u := strings.ToUpper(q)
	isWord := func(c byte) bool {
		return c == '_' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
	}
	for i := 0; ; {
		j := strings.Index(u[i:], word)
		if j < 0 {
			return false
		}
		j += i
		if (j == 0 || !isWord(u[j-1])) && (j+len(word) == len(u) || !isWord(u[j+len(word)])) {
			return true
		}
		i = j + 1
	}
}

// BumpConfigRev marks the configuration as changed and returns the new revision.
func (s *Store) BumpConfigRev(ctx context.Context) (int64, error) {
	if _, err := s.q.ExecContext(ctx, `UPDATE meta SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT) WHERE key = 'config_rev'`); err != nil {
		return 0, err
	}
	return s.ConfigRev(ctx)
}

// DeployState returns the settings revision and the revision of the active version in
// one statement, so a deploy committing in between can't make them look out of step.
// hasActive is false before the first successful deploy.
func (s *Store) DeployState(ctx context.Context) (rev, activeRev int64, hasActive bool, err error) {
	var active sql.NullInt64
	err = s.q.QueryRowContext(ctx, `SELECT
		(SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'config_rev'),
		(SELECT config_rev FROM config_versions WHERE status = 'active' ORDER BY id DESC LIMIT 1)`).Scan(&rev, &active)
	return rev, active.Int64, active.Valid, err
}

func (s *Store) ConfigRev(ctx context.Context) (int64, error) {
	var v int64
	err := s.q.QueryRowContext(ctx, `SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'config_rev'`).Scan(&v)
	return v, err
}

// migrationLockID is the PostgreSQL advisory lock that serializes migrations between
// processes sharing one database ("corvus" in ASCII). It must never change: two versions
// using different keys would not exclude each other.
const migrationLockID int64 = 0x636f72767573

// migrationBusyTimeout is how long (ms) a SQLite migration run waits for another process
// that is migrating the same file (a table rebuild can take a while on a large database).
// The connection goes back to the DSN's 5000 ms afterwards.
const migrationBusyTimeout = 600000

// Test hooks: migrationPreClaimHook runs after a version was found missing and before its
// transaction starts, migrationApplyHook after the version was claimed and before its SQL.
var migrationPreClaimHook, migrationApplyHook func(version string)

// migrate applies the embedded migrations that are not recorded in schema_migrations.
// Several processes may open the same database at once (an overlapping restart, a second
// container on the same PostgreSQL), so every migration first claims its version inside
// its own transaction: the process that inserts the row runs the SQL, the others find the
// row and skip it. On SQLite the claim is the transaction's first write, so it takes the
// write lock (as BEGIN IMMEDIATE would) and the others wait for the commit; on PostgreSQL a
// transaction-level advisory lock does the same (it also works behind PgBouncer in
// transaction mode).
func (s *Store) migrate(ctx context.Context) error {
	conn, err := s.migrationConn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if s.dialect == SQLite {
		if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout = %d", migrationBusyTimeout)); err != nil {
			return err
		}
		defer conn.ExecContext(context.Background(), "PRAGMA busy_timeout = 5000")
	}
	q := s.wrap(conn)
	waited := false // the "waiting" message is logged once per run
	err = s.migrationTx(ctx, conn, &waited, func(tx querier) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMP NOT NULL)`)
		return err
	})
	if err != nil {
		return err
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, name := range names {
		version := strings.TrimSuffix(strings.TrimPrefix(name, "migrations/"), ".sql")
		// cheap check without a write lock, so an up-to-date database opens without waiting
		var n int
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		if migrationPreClaimHook != nil {
			migrationPreClaimHook(version)
		}
		body, _ := migrations.ReadFile(name)
		err := s.migrationTx(ctx, conn, &waited, func(tx querier) error {
			res, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?) ON CONFLICT(version) DO NOTHING`, version, now())
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n == 0 {
				return errMigrationClaimed // another process applied it meanwhile
			}
			if migrationApplyHook != nil {
				migrationApplyHook(version)
			}
			if _, err := tx.ExecContext(ctx, migrationSQL(s.dialect, string(body))); err != nil {
				return fmt.Errorf("migration %s: %w", version, err)
			}
			if hook := afterMigration[version]; hook != nil {
				if err := hook(ctx, &Store{db: s.db, q: tx, tx: true, dialect: s.dialect}); err != nil {
					return fmt.Errorf("migration %s: %w", version, err)
				}
			}
			return nil
		})
		if err != nil && !errors.Is(err, errMigrationClaimed) {
			return err
		}
	}
	return nil
}

var errMigrationClaimed = errors.New("migration applied by another process")

// migrationConn opens the connection the migrations run on. A new SQLite connection
// switches the file to WAL; when several processes do that to a new database at once,
// SQLite reports "database is locked" to all but one without waiting (it would otherwise
// deadlock), so that error is retried for a while.
func (s *Store) migrationConn(ctx context.Context) (*sql.Conn, error) {
	deadline := time.Now().Add(30 * time.Second)
	for wait := 20 * time.Millisecond; ; wait = min(2*wait, 500*time.Millisecond) {
		conn, err := s.db.Conn(ctx)
		if err == nil || s.dialect != SQLite || !isBusy(err) || time.Now().After(deadline) {
			return conn, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// isBusy reports whether err is SQLite's "database is locked" (SQLITE_BUSY).
func isBusy(err error) bool {
	return strings.Contains(err.Error(), "SQLITE_BUSY") || strings.Contains(err.Error(), "database is locked")
}

// migrationTx runs fn in a transaction on conn; on PostgreSQL the transaction first takes
// the migration advisory lock, which it holds until it commits or rolls back.
func (s *Store) migrationTx(ctx context.Context, conn *sql.Conn, waited *bool, fn func(tx querier) error) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if s.dialect == Postgres {
		var got bool
		if err := tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock($1)`, migrationLockID).Scan(&got); err != nil {
			tx.Rollback()
			return err
		}
		if !got {
			if !*waited {
				*waited = true
				slog.Info("waiting for another Corvus process to finish database migrations")
			}
			if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, migrationLockID); err != nil {
				tx.Rollback()
				return err
			}
		}
	}
	if err := fn(s.wrap(tx)); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// oversizeOrPass: the stored oversize setting ("" from callers that do not set it is the
// behaviour from before the setting existed).
func oversizeOrPass(v string) string {
	if v == "" {
		return BodyOversizePass
	}
	return v
}

func pathsJSON(p []string) string {
	if p == nil {
		return "[]"
	}
	return toJSON(p)
}

// fakeBotsOrOff stores an unset fake-bot setting as off.
func fakeBotsOrOff(v string) string {
	if v == "" {
		return FakeBotsOff
	}
	return v
}

func exemptJSON(e []ExploitExemption) string {
	if e == nil {
		return "[]"
	}
	return toJSON(e)
}

func now() time.Time { return time.Now().UTC().Truncate(time.Second) }

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// ------------------------------------------------------------------ users & sessions

type User struct {
	ID          int64      `json:"id"`
	Email       string     `json:"email"`
	Name        string     `json:"name"`
	Role        string     `json:"role"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
	MFAEnabled  bool       `json:"mfa_enabled"`
	Disabled    bool       `json:"disabled"`
	SSOLinked   bool       `json:"sso_linked,omitempty"` // set by ListUsers only
	hash        string
	totpSecret  string
	recovery    string
}

func (u *User) TOTPSecret() string    { return u.totpSecret }
func (u *User) RecoveryCodes() string { return u.recovery }

func (u *User) PasswordHash() string { return u.hash }

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(ctx context.Context, email, name, hash, role string) (*User, error) {
	res, err := s.q.ExecContext(ctx, `INSERT INTO users(email, name, password_hash, role, created_at) VALUES (?,?,?,?,?)`,
		strings.ToLower(email), name, hash, role, now())
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.UserByID(ctx, id)
}

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	u := &User{}
	var last sql.NullTime
	var mfa, dis int
	if err := row.Scan(&u.ID, &u.Email, &u.Name, &u.hash, &u.Role, &u.CreatedAt, &last, &u.totpSecret, &mfa, &u.recovery, &dis); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if last.Valid {
		u.LastLoginAt = &last.Time
	}
	u.MFAEnabled, u.Disabled = mfa == 1, dis == 1
	return u, nil
}

const userCols = `id, email, name, password_hash, role, created_at, last_login_at, totp_secret, mfa_enabled, recovery_codes, disabled`

// userColsU is userCols for queries joining users as "u".
const userColsU = `u.id, u.email, u.name, u.password_hash, u.role, u.created_at, u.last_login_at, u.totp_secret, u.mfa_enabled, u.recovery_codes, u.disabled`

func (s *Store) UserByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.q.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

func (s *Store) UserByEmail(ctx context.Context, email string) (*User, error) {
	return scanUser(s.q.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE email = ?`, strings.ToLower(email)))
}

func (s *Store) TouchLogin(ctx context.Context, id int64) error {
	_, err := s.q.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, now(), id)
	return err
}

func (s *Store) UpdatePassword(ctx context.Context, id int64, hash string) error {
	_, err := s.q.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, id)
	return err
}

func (s *Store) CreateSession(ctx context.Context, tokenHash string, userID int64, ttl time.Duration, ip, ua string) error {
	t := now()
	_, err := s.q.ExecContext(ctx, `INSERT INTO sessions(token_hash, user_id, created_at, expires_at, ip, user_agent) VALUES (?,?,?,?,?,?)`,
		tokenHash, userID, t, t.Add(ttl), ip, ua)
	return err
}

// SessionIdle is how long a session may stay unused before it expires.
const SessionIdle = 30 * time.Minute

// sessionTouchWait bounds how long SessionUser waits to record session activity.
var sessionTouchWait = 250 * time.Millisecond

// SessionUser returns the user for a live session (absolute and idle expiry).
func (s *Store) SessionUser(ctx context.Context, tokenHash string) (*User, error) {
	t := now()
	u, err := scanUser(s.q.QueryRowContext(ctx, `SELECT u.id, u.email, u.name, u.password_hash, u.role, u.created_at, u.last_login_at, u.totp_secret, u.mfa_enabled, u.recovery_codes, u.disabled
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = ? AND s.expires_at > ? AND COALESCE(s.last_seen_at, s.created_at) > ? AND u.disabled = 0`, tokenHash, t, t.Add(-SessionIdle)))
	if err != nil {
		return nil, err
	}
	// Best effort and bounded: while a deploy holds the writer, skip the touch (it is
	// retried on the next request) instead of stalling every console request.
	tctx, cancel := context.WithTimeout(ctx, sessionTouchWait)
	defer cancel()
	_, _ = s.q.ExecContext(tctx, `UPDATE sessions SET last_seen_at = ? WHERE token_hash = ? AND COALESCE(last_seen_at, created_at) < ?`, t, tokenHash, t.Add(-time.Minute))
	return u, nil
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.q.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

func (s *Store) DeleteUserSessions(ctx context.Context, userID int64) error {
	_, err := s.q.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

func (s *Store) PurgeExpiredSessions(ctx context.Context) error {
	_, err := s.q.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now())
	return err
}

// ------------------------------------------------------------------ certificates

type Certificate struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	Domains   []string  `json:"domains"`
	NotAfter  time.Time `json:"not_after"`
	CreatedAt time.Time `json:"created_at"`
	Status    string    `json:"status"` // valid | pending | error
	LastError string    `json:"last_error"`
	AutoRenew bool      `json:"auto_renew"`
	Challenge string    `json:"challenge,omitempty"`
	// DNSCredentialID is the saved DNS credential used for DNS-01 issuance and renewals.
	DNSCredentialID *int64   `json:"dns_credential_id,omitempty"`
	ACME            ACMEInfo `json:"-"`

	// LastErrorHint classifies LastError (internal/hints); computed when read, not stored.
	LastErrorHint string `json:"last_error_hint,omitempty"`
}

// ACMEInfo is the issuance configuration of an ACME certificate.
type ACMEInfo struct {
	Email       string `json:"email,omitempty"`
	Challenge   string `json:"challenge,omitempty"` // http-01 | dns-01
	DNSProvider string `json:"dns_provider,omitempty"`
	Credentials string `json:"credentials,omitempty"` // encrypted JSON (data key); legacy, see DNSCredentialID
	Staging     bool   `json:"staging,omitempty"`
}

func (s *Store) CreateCertificate(ctx context.Context, c *Certificate) error {
	c.CreatedAt = now()
	if c.Status == "" {
		c.Status = "valid"
	}
	res, err := s.q.ExecContext(ctx, `INSERT INTO certificates(name, kind, domains, not_after, created_at, status, last_error, auto_renew, acme, dns_credential_id) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		c.Name, c.Kind, toJSON(c.Domains), c.NotAfter.UTC(), c.CreatedAt, c.Status, c.LastError, b2i(c.AutoRenew), toJSON(c.ACME), c.DNSCredentialID)
	if err != nil {
		return err
	}
	c.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) ListCertificates(ctx context.Context) ([]Certificate, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT id, name, kind, domains, not_after, created_at, status, last_error, auto_renew, acme, dns_credential_id FROM certificates ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Certificate{}
	for rows.Next() {
		var c Certificate
		var domains, acme string
		var auto int
		var cred sql.NullInt64
		if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &domains, &c.NotAfter, &c.CreatedAt, &c.Status, &c.LastError, &auto, &acme, &cred); err != nil {
			return nil, err
		}
		if cred.Valid {
			c.DNSCredentialID = &cred.Int64
		}
		_ = json.Unmarshal([]byte(domains), &c.Domains)
		_ = json.Unmarshal([]byte(acme), &c.ACME)
		c.AutoRenew = auto == 1
		c.Challenge = c.ACME.Challenge
		c.LastErrorHint = hints.ACME(c.LastError)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) CertificateByID(ctx context.Context, id int64) (*Certificate, error) {
	list, err := s.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, ErrNotFound
}

func (s *Store) DeleteCertificate(ctx context.Context, id int64) error {
	var n int
	if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM proxy_hosts WHERE certificate_id = ?`, id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("certificate is used by %d proxy host(s)", n)
	}
	if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM redirection_hosts WHERE certificate_id = ?`, id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("certificate is used by %d redirection host(s)", n)
	}
	if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM streams WHERE certificate_id = ?`, id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("certificate is used by %d stream(s)", n)
	}
	res, err := s.q.ExecContext(ctx, `DELETE FROM certificates WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ------------------------------------------------------------------ access queues

type Waitroom struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Enabled   bool      `json:"enabled"`
	Capacity  int       `json:"capacity"`
	ActiveTTL int       `json:"active_ttl"`
	GrantTTL  int       `json:"grant_ttl"`
	QueueTTL  int       `json:"queue_ttl"`
	Refresh   int       `json:"refresh"`
	AdmitRate int       `json:"admit_rate"`
	FailMode  string    `json:"fail_mode"`
	MaxQueue  int       `json:"max_queue"`
	MaxNewIP  int       `json:"max_new_per_ip"`
	BindIP    bool      `json:"bind_ip"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const wrCols = `id, name, enabled, capacity, active_ttl, grant_ttl, queue_ttl, refresh, admit_rate, fail_mode, max_queue, max_new_per_ip, bind_ip, created_at, updated_at`

func scanWaitroom(row interface{ Scan(...any) error }) (*Waitroom, error) {
	w := &Waitroom{}
	var en, bind int
	if err := row.Scan(&w.ID, &w.Name, &en, &w.Capacity, &w.ActiveTTL, &w.GrantTTL, &w.QueueTTL, &w.Refresh, &w.AdmitRate, &w.FailMode, &w.MaxQueue, &w.MaxNewIP, &bind, &w.CreatedAt, &w.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	w.Enabled, w.BindIP = en == 1, bind == 1
	return w, nil
}

func (s *Store) ListWaitrooms(ctx context.Context) ([]Waitroom, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT `+wrCols+` FROM waitrooms ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Waitroom{}
	for rows.Next() {
		w, err := scanWaitroom(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *w)
	}
	return out, rows.Err()
}

func (s *Store) WaitroomByID(ctx context.Context, id int64) (*Waitroom, error) {
	return scanWaitroom(s.q.QueryRowContext(ctx, `SELECT `+wrCols+` FROM waitrooms WHERE id = ?`, id))
}

func (s *Store) SaveWaitroom(ctx context.Context, w *Waitroom) error {
	t := now()
	if w.ID == 0 {
		res, err := s.q.ExecContext(ctx, `INSERT INTO waitrooms(name, enabled, capacity, active_ttl, grant_ttl, queue_ttl, refresh, admit_rate, fail_mode, max_queue, max_new_per_ip, bind_ip, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, w.Name, b2i(w.Enabled), w.Capacity, w.ActiveTTL, w.GrantTTL, w.QueueTTL, w.Refresh, w.AdmitRate, w.FailMode, w.MaxQueue, w.MaxNewIP, b2i(w.BindIP), t, t)
		if err != nil {
			return err
		}
		w.ID, _ = res.LastInsertId()
		w.CreatedAt, w.UpdatedAt = t, t
		return nil
	}
	res, err := s.q.ExecContext(ctx, `UPDATE waitrooms SET name=?, enabled=?, capacity=?, active_ttl=?, grant_ttl=?, queue_ttl=?, refresh=?, admit_rate=?, fail_mode=?, max_queue=?, max_new_per_ip=?, bind_ip=?, updated_at=? WHERE id=?`,
		w.Name, b2i(w.Enabled), w.Capacity, w.ActiveTTL, w.GrantTTL, w.QueueTTL, w.Refresh, w.AdmitRate, w.FailMode, w.MaxQueue, w.MaxNewIP, b2i(w.BindIP), t, w.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	w.UpdatedAt = t
	return nil
}

func (s *Store) DeleteWaitroom(ctx context.Context, id int64) error {
	var n int
	if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM proxy_hosts WHERE waitroom_id = ?`, id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("access queue is used by %d proxy host(s)", n)
	}
	res, err := s.q.ExecContext(ctx, `DELETE FROM waitrooms WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ------------------------------------------------------------------ proxy hosts

type ProxyHost struct {
	ID            int64    `json:"id"`
	Domains       []string `json:"domains"`
	ForwardScheme string   `json:"forward_scheme"`
	ForwardHost   string   `json:"forward_host"`
	ForwardPort   int      `json:"forward_port"`
	// ExtraTargets are further backends served round-robin together with ForwardHost/
	// ForwardPort (the first target); empty = a single target. Same scheme for all.
	ExtraTargets  []Target `json:"extra_targets"`
	Websocket     bool     `json:"websocket"`
	CertificateID *int64   `json:"certificate_id"`
	SSLForced     bool     `json:"ssl_forced"`
	HTTP2         bool     `json:"http2"`
	// HTTP3: the host is also served over HTTP/3 (QUIC, UDP) when it has a certificate
	// and the gateway allows it (CORVUS_HTTP3). Off until chosen (migration 0046).
	HTTP3          bool   `json:"http3"`
	WaitroomID     *int64 `json:"waitroom_id"`
	WaitroomPath   string `json:"waitroom_path"`
	AdvancedConfig string `json:"advanced_config"`
	Enabled        bool   `json:"enabled"`
	ClientIP       string `json:"client_ip"` // direct | cloudflare | trusted_proxies
	RateLimitID    *int64 `json:"rate_limit_id"`
	// RateLimitPaths: further policies for path prefixes, applied on top of RateLimitID.
	RateLimitPaths []RateLimitPath `json:"rate_limit_paths"`
	AccessListID   *int64          `json:"access_list_id"`
	BlockExploits  bool            `json:"block_exploits"`
	BodyInspection string          `json:"body_inspection"` // off | log | block
	BodyMaxKB      int             `json:"body_max_kb"`
	// BodyOversize: what happens to a request body above BodyMaxKB, which is not
	// inspected (BodyOversizePass, BodyOversizeBlock). Block applies only while body
	// inspection is in block mode; paths under BodyOversizePassPaths (upload endpoints)
	// let such bodies pass. Hosts from before the setting have pass (migration 0038).
	BodyOversize          string   `json:"body_oversize"`
	BodyOversizePassPaths []string `json:"body_oversize_pass"`
	// ExploitExempt: attack-pattern categories ("block exploits") not blocked on this
	// host, everywhere or under a path prefix.
	ExploitExempt  []ExploitExemption `json:"exploit_exempt"`
	BasicAuthUsers []string           `json:"basic_auth_users,omitempty"` // read-only, filled by the API
	CreatedAt      time.Time          `json:"created_at"`
	UpdatedAt      time.Time          `json:"updated_at"`

	SecurityHeaders string `json:"security_headers"` // off | basic | strict

	// "Under attack" mode: off | on (challenge every request) | auto (active while the
	// control plane sees an attack, see internal/underattack).
	UnderAttack       string            `json:"under_attack"`
	UnderAttackConfig UnderAttackConfig `json:"under_attack_config"`
	// FakeBots: what happens to a request whose User-Agent claims a verified bot
	// (internal/bots) from an address outside its published networks: off | log |
	// challenge | block (FakeBots*). Off for every host until chosen (migration 0044).
	FakeBots string `json:"fake_bots"`

	MaxUploadMB      *int `json:"max_upload_mb"`      // nil = global default (100 MB), 0 = unlimited
	UpstreamTimeoutS *int `json:"upstream_timeout_s"` // upstream read/send timeout; nil = default (60 s); WebSocket hosts at least 1 h
	Gzip             bool `json:"gzip"`               // compress text responses

	Notes string `json:"notes"` // free text for people; not used by the gateway

	// Custom locations: path prefixes routed to their own upstream (NPM "custom locations").
	Locations []Location `json:"locations"`

	// Content is what the host answers with: ContentForward (proxy to the forward host,
	// the default) or ContentPage (serve Page; the forward target is not used).
	Content string     `json:"content"`
	Page    StaticPage `json:"page"`

	// Login is the login page in front of the host (#294); zero = none.
	Login HostLogin `json:"login"`
	// BackendTLS: how the certificate of an HTTPS backend is checked (host, pool and
	// custom locations alike).
	BackendTLS BackendTLS `json:"backend_tls"`
}

// What a proxy host does with request bodies above its inspection limit.
const (
	BodyOversizePass  = "pass"
	BodyOversizeBlock = "block"
)

// ExploitExemption switches one attack-pattern category off for a proxy host: under the
// path prefix Path, or everywhere when Path is empty.
type ExploitExemption struct {
	Category string `json:"category"`
	Path     string `json:"path"`
}

// Content modes of a proxy host.
const (
	ContentForward = "forward"
	ContentPage    = "page"
)

// Static page templates (StaticPage.Template).
const (
	PageParked      = "parked"
	PageComingSoon  = "coming_soon"
	PageMaintenance = "maintenance"
	PageCustom      = "custom"
)

// StaticPage is the page a proxy host in ContentPage mode serves for every path (custom
// locations excepted): a built-in template with an optional title and message, or the
// operator's own HTML.
type StaticPage struct {
	Template string `json:"template"` // parked | coming_soon | maintenance | custom
	Status   int    `json:"status"`   // 200 | 404 | 410 | 503
	Title    string `json:"title"`    // built-in templates: replaces the default heading ("" = default)
	Message  string `json:"message"`  // built-in templates: replaces the default text ("" = default)
	HTML     string `json:"html"`     // custom: the page, served as is
	// HTMLBytes is the size of HTML (read-only, never stored). The proxy host list leaves
	// HTML out and reports only its size; GET /api/proxy-hosts/{id} returns both.
	HTMLBytes int `json:"html_bytes"`
}

// IsZero reports whether no page was set.
func (p StaticPage) IsZero() bool { p.HTMLBytes = 0; return p == StaticPage{} }

// IsPage reports whether the host serves a static page instead of forwarding.
func (h *ProxyHost) IsPage() bool { return h.Content == ContentPage }

// Location routes a path prefix of a proxy host to its own upstream. It keeps the host's
// protections (security rules, bans, rate limit, Basic auth, access queue).
type Location struct {
	Path           string `json:"path"` // prefix, e.g. /api; "/" replaces the host's forward host
	ForwardScheme  string `json:"forward_scheme"`
	ForwardHost    string `json:"forward_host"`
	ForwardPort    int    `json:"forward_port"`
	ForwardPath    string `json:"forward_path"`    // optional: replaces the matched prefix
	AdvancedConfig string `json:"advanced_config"` // optional nginx directives for this location
}

// BackendTLS says how the gateway checks the certificate an HTTPS backend presents.
// Hosts created before the setting existed have Verify off (stored explicitly by the
// migration), which is what the gateway did then; new hosts verify.
type BackendTLS struct {
	// Verify: the backend's certificate must chain to a trusted CA and match Name;
	// otherwise the connection is closed before the request is sent (502).
	Verify bool `json:"verify"`
	// Name is the name expected in the certificate, also sent as SNI ("" = the forward
	// host as entered). Needed when the forward host is an IP address or an internal
	// name the certificate does not carry.
	Name string `json:"name"`
	// CA is a PEM bundle of the CAs to trust instead of the system's public CAs
	// (a private CA, or the backend's self-signed certificate itself); "" = system CAs.
	CA string `json:"ca"`
}

// Target is one backend of a proxy host's pool (see ProxyHost.ExtraTargets).
type Target struct {
	ForwardHost string `json:"forward_host"`
	ForwardPort int    `json:"forward_port"`
}

// Targets returns all forward targets of the host: the forward host first, then the
// extra targets.
func (h *ProxyHost) Targets() []Target {
	return append([]Target{{ForwardHost: h.ForwardHost, ForwardPort: h.ForwardPort}}, h.ExtraTargets...)
}

// UnderAttackConfig holds the parameters of a host's "under attack" mode. Zero values
// are replaced with the defaults by validate.ProxyHost.
type UnderAttackConfig struct {
	Mode       string `json:"mode"`       // challenge type: js | cookie
	Difficulty int    `json:"difficulty"` // proof-of-work bits (js)
	TTL        int    `json:"ttl_s"`      // pass cookie lifetime, seconds
	Bind       string `json:"bind"`       // ip | ip_ua
	// Auto mode: activate when, over the last WindowS seconds, the host served more
	// than RPS requests per second, or at least BlockedPct percent of its requests were
	// blocked or rate-limited (0 = ratio not used); stay active until DurationS seconds
	// after the last round in which a threshold was exceeded.
	RPS        float64  `json:"rps"`
	BlockedPct *float64 `json:"blocked_pct"` // nil = default
	WindowS    int      `json:"window_s"`
	DurationS  int      `json:"duration_s"`
	// CookieDomain (optional): parent domain of all the host's names ("example.com").
	// The pass is then set for it, and every host with the same setting accepts it.
	CookieDomain string `json:"cookie_domain,omitempty"`
	// VerifiedBots: requests of verified bots (catalogue User-Agent from the bot's
	// published networks, internal/bots) are not challenged by the mode. nil = on, also
	// for hosts stored before the setting existed.
	VerifiedBots *bool `json:"verified_bots,omitempty"`
}

// LetsVerifiedBots reports whether the mode lets verified bots through (nil = yes).
func (c UnderAttackConfig) LetsVerifiedBots() bool { return c.VerifiedBots == nil || *c.VerifiedBots }

// What a proxy host does with requests that claim to be a verified bot and are not
// (ProxyHost.FakeBots).
const (
	FakeBotsOff       = "off"
	FakeBotsLog       = "log"
	FakeBotsChallenge = "challenge"
	FakeBotsBlock     = "block"
)

const phCols = `id, domains, forward_scheme, forward_host, forward_port, websocket, certificate_id, ssl_forced, http2, waitroom_id, waitroom_path, advanced_config, enabled, client_ip, rate_limit_id, access_list_id, block_exploits, body_inspection, body_max_kb, security_headers, under_attack, under_attack_config, max_upload_mb, upstream_timeout_s, gzip, locations, extra_targets, content, page, notes, login, backend_tls, body_oversize, body_oversize_pass, exploit_exempt, rate_limit_paths, fake_bots, http3, created_at, updated_at`

func scanProxyHost(row interface{ Scan(...any) error }) (*ProxyHost, error) {
	h := &ProxyHost{}
	var domains, uaCfg, locs, extra, page, login, btls, oversizePass, exempt, rlPaths string
	var ws, ssl, h2, h3, enabled, blockExploits, gzip int
	var cert, waitroomID, rl, accessListID, maxUploadMB, upstreamTimeout sql.NullInt64
	if err := row.Scan(&h.ID, &domains, &h.ForwardScheme, &h.ForwardHost, &h.ForwardPort, &ws, &cert, &ssl, &h2, &waitroomID, &h.WaitroomPath, &h.AdvancedConfig, &enabled,
		&h.ClientIP, &rl, &accessListID, &blockExploits, &h.BodyInspection, &h.BodyMaxKB, &h.SecurityHeaders, &h.UnderAttack, &uaCfg, &maxUploadMB, &upstreamTimeout, &gzip, &locs, &extra, &h.Content, &page, &h.Notes, &login, &btls, &h.BodyOversize, &oversizePass, &exempt, &rlPaths, &h.FakeBots, &h3, &h.CreatedAt, &h.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(domains), &h.Domains)
	_ = json.Unmarshal([]byte(uaCfg), &h.UnderAttackConfig)
	_ = json.Unmarshal([]byte(locs), &h.Locations)
	if h.Locations == nil {
		h.Locations = []Location{}
	}
	_ = json.Unmarshal([]byte(extra), &h.ExtraTargets)
	if h.ExtraTargets == nil {
		h.ExtraTargets = []Target{}
	}
	_ = json.Unmarshal([]byte(page), &h.Page)
	h.Page.HTMLBytes = len(h.Page.HTML)
	h.Login = loginFromJSON(login)
	_ = json.Unmarshal([]byte(btls), &h.BackendTLS)
	_ = json.Unmarshal([]byte(oversizePass), &h.BodyOversizePassPaths)
	if h.BodyOversizePassPaths == nil {
		h.BodyOversizePassPaths = []string{}
	}
	_ = json.Unmarshal([]byte(exempt), &h.ExploitExempt)
	if h.ExploitExempt == nil {
		h.ExploitExempt = []ExploitExemption{}
	}
	_ = json.Unmarshal([]byte(rlPaths), &h.RateLimitPaths)
	if h.RateLimitPaths == nil {
		h.RateLimitPaths = []RateLimitPath{}
	}
	h.Websocket, h.SSLForced, h.HTTP2, h.HTTP3, h.Enabled = ws == 1, ssl == 1, h2 == 1, h3 == 1, enabled == 1
	if cert.Valid {
		h.CertificateID = &cert.Int64
	}
	if waitroomID.Valid {
		h.WaitroomID = &waitroomID.Int64
	}
	if rl.Valid {
		h.RateLimitID = &rl.Int64
	}
	if accessListID.Valid {
		h.AccessListID = &accessListID.Int64
	}
	h.BlockExploits, h.Gzip = blockExploits == 1, gzip == 1
	if maxUploadMB.Valid {
		v := int(maxUploadMB.Int64)
		h.MaxUploadMB = &v
	}
	if upstreamTimeout.Valid {
		v := int(upstreamTimeout.Int64)
		h.UpstreamTimeoutS = &v
	}
	return h, nil
}

func (s *Store) ListProxyHosts(ctx context.Context) ([]ProxyHost, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT `+phCols+` FROM proxy_hosts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProxyHost{}
	for rows.Next() {
		h, err := scanProxyHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *h)
	}
	return out, rows.Err()
}

func (s *Store) ProxyHostByID(ctx context.Context, id int64) (*ProxyHost, error) {
	return scanProxyHost(s.q.QueryRowContext(ctx, `SELECT `+phCols+` FROM proxy_hosts WHERE id = ?`, id))
}

func (s *Store) SaveProxyHost(ctx context.Context, h *ProxyHost) error {
	t := now()
	if h.SecurityHeaders == "" {
		h.SecurityHeaders = "off"
	}
	if h.UnderAttack == "" {
		h.UnderAttack = "off"
	}
	uaCfg := toJSON(h.UnderAttackConfig)
	if h.Locations == nil {
		h.Locations = []Location{}
	}
	locs := toJSON(h.Locations)
	if h.ExtraTargets == nil {
		h.ExtraTargets = []Target{}
	}
	extra := toJSON(h.ExtraTargets)
	if h.Content == "" {
		h.Content = ContentForward
	}
	h.Page.HTMLBytes = len(h.Page.HTML)
	stored := h.Page
	stored.HTMLBytes = 0 // derived, not stored
	page := toJSON(stored)
	login := loginToJSON(h.Login)
	if h.RateLimitPaths == nil {
		h.RateLimitPaths = []RateLimitPath{}
	}
	rlPaths := toJSON(h.RateLimitPaths)
	if h.ID == 0 {
		res, err := s.q.ExecContext(ctx, `INSERT INTO proxy_hosts(domains, forward_scheme, forward_host, forward_port, websocket, certificate_id, ssl_forced, http2, waitroom_id, waitroom_path, advanced_config, enabled, client_ip, rate_limit_id, access_list_id, block_exploits, body_inspection, body_max_kb, security_headers, under_attack, under_attack_config, max_upload_mb, upstream_timeout_s, gzip, locations, extra_targets, content, page, notes, login, backend_tls, body_oversize, body_oversize_pass, exploit_exempt, rate_limit_paths, fake_bots, http3, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			toJSON(h.Domains), h.ForwardScheme, h.ForwardHost, h.ForwardPort, b2i(h.Websocket), h.CertificateID, b2i(h.SSLForced), b2i(h.HTTP2),
			h.WaitroomID, h.WaitroomPath, h.AdvancedConfig, b2i(h.Enabled), h.ClientIP, h.RateLimitID, h.AccessListID, b2i(h.BlockExploits), h.BodyInspection, h.BodyMaxKB, h.SecurityHeaders, h.UnderAttack, uaCfg, h.MaxUploadMB, h.UpstreamTimeoutS, b2i(h.Gzip), locs, extra, h.Content, page, h.Notes, login, toJSON(h.BackendTLS), oversizeOrPass(h.BodyOversize), pathsJSON(h.BodyOversizePassPaths), exemptJSON(h.ExploitExempt), rlPaths, fakeBotsOrOff(h.FakeBots), b2i(h.HTTP3), t, t)
		if err != nil {
			return err
		}
		h.ID, _ = res.LastInsertId()
		h.CreatedAt, h.UpdatedAt = t, t
		return nil
	}
	res, err := s.q.ExecContext(ctx, `UPDATE proxy_hosts SET domains=?, forward_scheme=?, forward_host=?, forward_port=?, websocket=?, certificate_id=?, ssl_forced=?, http2=?, waitroom_id=?, waitroom_path=?, advanced_config=?, enabled=?, client_ip=?, rate_limit_id=?, access_list_id=?, block_exploits=?, body_inspection=?, body_max_kb=?, security_headers=?, under_attack=?, under_attack_config=?, max_upload_mb=?, upstream_timeout_s=?, gzip=?, locations=?, extra_targets=?, content=?, page=?, notes=?, login=?, backend_tls=?, body_oversize=?, body_oversize_pass=?, exploit_exempt=?, rate_limit_paths=?, fake_bots=?, http3=?, updated_at=? WHERE id=?`,
		toJSON(h.Domains), h.ForwardScheme, h.ForwardHost, h.ForwardPort, b2i(h.Websocket), h.CertificateID, b2i(h.SSLForced), b2i(h.HTTP2),
		h.WaitroomID, h.WaitroomPath, h.AdvancedConfig, b2i(h.Enabled), h.ClientIP, h.RateLimitID, h.AccessListID, b2i(h.BlockExploits), h.BodyInspection, h.BodyMaxKB, h.SecurityHeaders, h.UnderAttack, uaCfg, h.MaxUploadMB, h.UpstreamTimeoutS, b2i(h.Gzip), locs, extra, h.Content, page, h.Notes, login, toJSON(h.BackendTLS), oversizeOrPass(h.BodyOversize), pathsJSON(h.BodyOversizePassPaths), exemptJSON(h.ExploitExempt), rlPaths, fakeBotsOrOff(h.FakeBots), b2i(h.HTTP3), t, h.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	h.UpdatedAt = t
	return nil
}

func (s *Store) DeleteProxyHost(ctx context.Context, id int64) error {
	res, err := s.q.ExecContext(ctx, `DELETE FROM proxy_hosts WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ------------------------------------------------------------------ config versions

type ConfigVersion struct {
	ID         int64     `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	CreatedBy  *int64    `json:"created_by"`
	Email      string    `json:"email"`
	Status     string    `json:"status"`
	Message    string    `json:"message"`
	TestOutput string    `json:"test_output"`
	RollbackOf *int64    `json:"rollback_of"`
	Dir        string    `json:"dir"`
	ConfigRev  int64     `json:"config_rev"`
	// Automatic: made by the control plane, not an operator (a fallback to an earlier
	// configuration or safe mode after the active one could not be used).
	Automatic bool `json:"automatic"`
}

func (s *Store) CreateVersion(ctx context.Context, v *ConfigVersion) error {
	v.CreatedAt = now()
	if v.Status == "" {
		v.Status = "pending"
	}
	res, err := s.q.ExecContext(ctx, `INSERT INTO config_versions(created_at, created_by, status, message, test_output, rollback_of, dir, config_rev, automatic) VALUES (?,?,?,?,?,?,?,?,?)`,
		v.CreatedAt, v.CreatedBy, v.Status, v.Message, v.TestOutput, v.RollbackOf, v.Dir, v.ConfigRev, b2i(v.Automatic))
	if err != nil {
		return err
	}
	v.ID, err = res.LastInsertId()
	return err
}

func (s *Store) SetVersionDir(ctx context.Context, id int64, dir string) error {
	_, err := s.q.ExecContext(ctx, `UPDATE config_versions SET dir = ? WHERE id = ?`, dir, id)
	return err
}

// FinishVersion records the outcome; on success every other active version becomes superseded.
func (s *Store) FinishVersion(ctx context.Context, id int64, ok bool, output string) error {
	return s.WithTx(ctx, func(tx *Store) error {
		status := "failed"
		if ok {
			status = "active"
			if _, err := tx.q.ExecContext(ctx, `UPDATE config_versions SET status='superseded' WHERE status='active' AND id <> ?`, id); err != nil {
				return err
			}
		}
		_, err := tx.q.ExecContext(ctx, `UPDATE config_versions SET status=?, test_output=? WHERE id=?`, status, output, id)
		return err
	})
}

const verCols = `v.id, v.created_at, v.created_by, COALESCE(u.email, ''), v.status, v.message, v.test_output, v.rollback_of, v.dir, v.config_rev, v.automatic`

func scanVersion(row interface{ Scan(...any) error }) (*ConfigVersion, error) {
	var v ConfigVersion
	var by, rb sql.NullInt64
	var auto int
	if err := row.Scan(&v.ID, &v.CreatedAt, &by, &v.Email, &v.Status, &v.Message, &v.TestOutput, &rb, &v.Dir, &v.ConfigRev, &auto); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if by.Valid {
		v.CreatedBy = &by.Int64
	}
	if rb.Valid {
		v.RollbackOf = &rb.Int64
	}
	v.Automatic = auto == 1
	return &v, nil
}

func (s *Store) ListVersions(ctx context.Context, limit, offset int) ([]ConfigVersion, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT `+verCols+` FROM config_versions v LEFT JOIN users u ON u.id = v.created_by ORDER BY v.id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConfigVersion{}
	for rows.Next() {
		v, err := scanVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, rows.Err()
}

// CountVersions returns the number of recorded configuration versions (for paging).
func (s *Store) CountVersions(ctx context.Context) (int64, error) {
	var n int64
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM config_versions`).Scan(&n)
	return n, err
}

func (s *Store) VersionByID(ctx context.Context, id int64) (*ConfigVersion, error) {
	return scanVersion(s.q.QueryRowContext(ctx, `SELECT `+verCols+` FROM config_versions v LEFT JOIN users u ON u.id = v.created_by WHERE v.id = ?`, id))
}

func (s *Store) ActiveVersion(ctx context.Context) (*ConfigVersion, error) {
	return scanVersion(s.q.QueryRowContext(ctx, `SELECT `+verCols+` FROM config_versions v LEFT JOIN users u ON u.id = v.created_by WHERE v.status = 'active' ORDER BY v.id DESC LIMIT 1`))
}

// VersionDirsInUse returns the directories referenced by the newest n versions plus the active one.
func (s *Store) VersionDirsInUse(ctx context.Context, n int) (map[string]bool, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT dir FROM config_versions WHERE dir <> '' AND (status = 'active' OR id IN (SELECT id FROM config_versions WHERE status <> 'failed' ORDER BY id DESC LIMIT ?))`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out[d] = true
	}
	return out, rows.Err()
}

// ------------------------------------------------------------------ audit

type AuditEntry struct {
	ID     int64           `json:"id"`
	TS     time.Time       `json:"ts"`
	UserID *int64          `json:"user_id"`
	Email  string          `json:"email"`
	Action string          `json:"action"`
	Target string          `json:"target"`
	Detail json.RawMessage `json:"detail"`
	IP     string          `json:"ip"`
}

// Size limits of an audit entry: longer targets are cut, larger details are replaced
// by a truncated preview (the stored detail stays valid JSON).
const (
	AuditTargetMax = 256
	AuditDetailMax = 32 << 10 // room for a whole host (create/update entries)
)

func (s *Store) Audit(ctx context.Context, userID *int64, action, target string, detail any, ip string) error {
	_, err := s.q.ExecContext(ctx, `INSERT INTO audit_log(ts, user_id, action, target, detail, ip) VALUES (?,?,?,?,?,?)`,
		now(), userID, action, truncUTF8(target, AuditTargetMax), auditJSON(detail), ip)
	return err
}

func auditJSON(detail any) string {
	j := toJSON(detail)
	if len(j) <= AuditDetailMax {
		return j
	}
	for n := AuditDetailMax / 2; ; n /= 2 { // escaping can grow the preview: shrink until it fits
		out := toJSON(map[string]any{"truncated": true, "size": len(j), "preview": truncUTF8(j, n)})
		if len(out) <= AuditDetailMax || n < 64 {
			return out
		}
	}
}

// truncUTF8 cuts s to at most max bytes without splitting a character ("…" marks a cut).
func truncUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max - len("…")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// Audit log retention: entries older than AuditRetention are removed, and at most
// AuditMaxRows of the newest entries are kept.
const (
	AuditRetention = 365 * 24 * time.Hour
	AuditMaxRows   = 500000
)

// PruneAudit removes audit entries older than before and all but the newest keep
// entries; it returns the number of rows removed.
func (s *Store) PruneAudit(ctx context.Context, before time.Time, keep int64) (int64, error) {
	res, err := s.q.ExecContext(ctx, `DELETE FROM audit_log WHERE ts < ?`, before.UTC().Truncate(time.Second))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	var maxID sql.NullInt64
	if err := s.q.QueryRowContext(ctx, `SELECT MAX(id) FROM audit_log`).Scan(&maxID); err != nil {
		return n, err
	}
	if maxID.Valid && maxID.Int64 > keep {
		res, err := s.q.ExecContext(ctx, `DELETE FROM audit_log WHERE id <= ?`, maxID.Int64-keep)
		if err != nil {
			return n, err
		}
		m, _ := res.RowsAffected()
		n += m
	}
	return n, nil
}

func (s *Store) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT a.id, a.ts, a.user_id, COALESCE(u.email, ''), a.action, a.target, a.detail, a.ip
		FROM audit_log a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var uid sql.NullInt64
		var detail string
		if err := rows.Scan(&e.ID, &e.TS, &uid, &e.Email, &e.Action, &e.Target, &detail, &e.IP); err != nil {
			return nil, err
		}
		if uid.Valid {
			e.UserID = &uid.Int64
		}
		e.Detail = json.RawMessage(detail)
		out = append(out, e)
	}
	return out, rows.Err()
}
