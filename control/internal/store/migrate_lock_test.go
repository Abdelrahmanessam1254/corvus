package store

import (
	"context"
	"database/sql"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// migrationVersions lists the embedded migrations by version, in order.
func migrationVersions(t *testing.T) []string {
	t.Helper()
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = strings.TrimSuffix(strings.TrimPrefix(n, "migrations/"), ".sql")
	}
	return out
}

// slowFirstMigration widens the race window: the first migration a process applies
// waits a little before its SQL runs. Restored when the test ends.
func slowFirstMigration(t *testing.T) {
	t.Helper()
	first := migrationVersions(t)[0]
	migrationApplyHook = func(version string) {
		if version == first {
			time.Sleep(30 * time.Millisecond)
		}
	}
	t.Cleanup(func() { migrationApplyHook = nil })
}

// openConcurrently opens target from n goroutines released at the same moment.
func openConcurrently(t *testing.T, target string, n int) []*Store {
	t.Helper()
	var wg sync.WaitGroup
	start := make(chan struct{})
	stores := make([]*Store, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			stores[i], errs[i] = Open(target)
		}(i)
	}
	close(start)
	wg.Wait()
	for i := range stores {
		if stores[i] != nil {
			s := stores[i]
			t.Cleanup(func() { s.Close() })
		}
	}
	for i, err := range errs {
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
	}
	return stores
}

// checkMigrationRows: every embedded migration is recorded exactly once.
func checkMigrationRows(t *testing.T, s *Store) {
	t.Helper()
	rows, err := s.q.QueryContext(context.Background(), `SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		got = append(got, v)
	}
	want := migrationVersions(t)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("schema_migrations:\n got %v\nwant %v", got, want)
	}
}

// Several processes opening one new SQLite database at the same moment (an overlapping
// restart, a second container on the same volume) all start, and each migration runs once.
func TestMigrateConcurrentOpen(t *testing.T) {
	slowFirstMigration(t)
	target := filepath.Join(t.TempDir(), "corvus.db")
	stores := openConcurrently(t, target, 8)
	checkMigrationRows(t, stores[0])
	// the stores work after the migration run (busy_timeout restored, schema complete)
	for _, s := range stores {
		if _, err := s.ConfigRev(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

// The same on PostgreSQL (CORVUS_TEST_PG_URL, a database the test may wipe).
func TestMigrateConcurrentOpenPG(t *testing.T) {
	url := os.Getenv("CORVUS_TEST_PG_URL")
	if url == "" {
		t.Skip("CORVUS_TEST_PG_URL not set")
	}
	s, err := Open(url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	slowFirstMigration(t)
	stores := openConcurrently(t, url, 8)
	checkMigrationRows(t, stores[0])
}

// A version recorded by another process after this process found it missing is neither
// run again nor an error: the claim inside the migration's transaction decides.
func TestMigrateSkipsVersionClaimedElsewhere(t *testing.T) {
	path := filepath.Join(t.TempDir(), "corvus.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ctx := context.Background()
	versions := migrationVersions(t)
	last := versions[len(versions)-1]
	if _, err := s.db.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = ?`, last); err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	claimed, applied := 0, 0
	migrationPreClaimHook = func(version string) {
		claimed++
		if _, err := other.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)`, version, now()); err != nil {
			t.Errorf("record %s: %v", version, err)
		}
	}
	migrationApplyHook = func(string) { applied++ }
	t.Cleanup(func() { migrationPreClaimHook, migrationApplyHook = nil, nil })
	if err := s.migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if claimed != 1 || applied != 0 {
		t.Fatalf("claimed %d, applied %d; want 1 and 0 (only %s was missing, and another process took it)", claimed, applied, last)
	}
	checkMigrationRows(t, s)
}
