package live

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"corvus/control/internal/store"
)

// fakeStore answers the Redis protocol well enough for the client: +OK to everything
// but PING (+PONG), AUTH and EVAL, whose replies the test sets.
type fakeStore struct {
	addr  string
	eval  atomic.Value // string: the raw reply to EVAL
	auth  atomic.Value // string: the raw reply to AUTH
	ping  atomic.Value // string: the raw reply to PING
	evals atomic.Int64
}

func newFakeStore(t *testing.T) *fakeStore {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeStore{addr: ln.Addr().String()}
	f.eval.Store(":1\r\n")
	f.auth.Store("+OK\r\n")
	f.ping.Store("+PONG\r\n")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeStore) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	for {
		head, err := br.ReadString('\n')
		if err != nil || !strings.HasPrefix(head, "*") {
			return
		}
		n, _ := strconv.Atoi(strings.TrimSpace(head[1:]))
		args := make([]string, 0, n)
		for i := 0; i < n; i++ {
			l, err := br.ReadString('\n')
			if err != nil || !strings.HasPrefix(l, "$") {
				return
			}
			size, _ := strconv.Atoi(strings.TrimSpace(l[1:]))
			buf := make([]byte, size+2)
			if _, err := io.ReadFull(br, buf); err != nil {
				return
			}
			args = append(args, string(buf[:size]))
		}
		reply := "+OK\r\n"
		switch strings.ToUpper(args[0]) {
		case "HELLO": // the client then falls back to AUTH
			reply = "-ERR unknown command 'HELLO'\r\n"
		case "AUTH":
			reply = f.auth.Load().(string)
		case "PING":
			reply = f.ping.Load().(string)
		case "EVAL", "EVALSHA":
			f.evals.Add(1)
			reply = f.eval.Load().(string)
		}
		if _, err := io.WriteString(c, reply); err != nil {
			return
		}
	}
}

func newLive(t *testing.T, addr string) *Live {
	t.Helper()
	script := filepath.Join(t.TempDir(), "waitroom.lua")
	if err := os.WriteFile(script, []byte("return 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := New(addr, "corvus", "pw", script)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.rdb.Close() })
	return l
}

// The store's refusal to run a script is reported with its own words; a store that runs
// scripts, or that cannot be reached at all (Ping's business), reports nothing.
func TestScriptError(t *testing.T) {
	ctx := context.Background()
	f := newFakeStore(t)
	l := newLive(t, f.addr)

	if !l.Ping(ctx) {
		t.Fatal("fake store not reachable")
	}
	if got := l.ScriptError(ctx); got != "" {
		t.Fatalf("scripts run: got %q", got)
	}
	if f.evals.Load() != 1 {
		t.Fatalf("EVAL sent %d times", f.evals.Load())
	}

	// Valkey whose Lua engine is a module that was not loaded (Alpine valkey 9.2 without
	// valkey-lua: images 1.10.12 to 1.12.0)
	const noEngine = "ERR Could not find scripting engine 'lua'"
	f.eval.Store("-" + noEngine + "\r\n")
	if got := l.ScriptError(ctx); got != noEngine {
		t.Fatalf("no engine: got %q", got)
	}
	// a user that may not run EVAL
	const noPerm = "NOPERM User corvus has no permissions to run the 'eval' command"
	f.eval.Store("-" + noPerm + "\r\n")
	if got := l.ScriptError(ctx); got != noPerm {
		t.Fatalf("no permission: got %q", got)
	}
	// an answer that is not the script's
	f.eval.Store(":7\r\n")
	if got := l.ScriptError(ctx); !strings.Contains(got, "unexpected reply") {
		t.Fatalf("wrong value: got %q", got)
	}
	// the live numbers say "not available" for the same reason
	f.eval.Store("-" + noEngine + "\r\n")
	if st := l.Room(ctx, store.Waitroom{Name: "sale", Capacity: 1, ActiveTTL: 60, GrantTTL: 30, QueueTTL: 60}); st.Available {
		t.Fatalf("room available without scripts: %+v", st)
	}

	// unreachable: not a scripting problem
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close()
	d := newLive(t, dead)
	if d.Ping(ctx) {
		t.Fatal("closed port answers")
	}
	if got := d.ScriptError(ctx); got != "" {
		t.Fatalf("unreachable store: got %q", got)
	}
	if got := (*Live)(nil).ScriptError(ctx); got != "" {
		t.Fatalf("nil: got %q", got)
	}
}

// A store that answers with an error before any script runs is "not connected", not "no
// scripts": it refuses the password or the user, is still loading its data, or is busy.
// Ping reports those; the script check stays silent and does not send EVAL.
func TestScriptErrorStoreNotAnswering(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct{ name, auth, ping, eval string }{
		{"wrong password", "-WRONGPASS invalid username-password pair or user is disabled.\r\n", "", ""},
		{"no auth", "", "-NOAUTH Authentication required.\r\n", "-NOAUTH Authentication required.\r\n"},
		{"loading", "", "-LOADING Valkey is loading the dataset in memory\r\n", "-LOADING Valkey is loading the dataset in memory\r\n"},
		{"busy", "", "-BUSY Valkey is busy running a script.\r\n", "-BUSY Valkey is busy running a script.\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeStore(t)
			if tc.auth != "" {
				f.auth.Store(tc.auth)
			}
			if tc.ping != "" {
				f.ping.Store(tc.ping)
			}
			if tc.eval != "" {
				f.eval.Store(tc.eval)
			}
			l := newLive(t, f.addr)
			if l.Ping(ctx) {
				t.Fatal("Ping reports a store that answers with an error as connected")
			}
			if got := l.ScriptError(ctx); got != "" {
				t.Fatalf("reported as a scripting failure: %q", got)
			}
			if n := f.evals.Load(); n != 0 {
				t.Fatalf("EVAL sent %d times to a store that does not answer PING", n)
			}
		})
	}
}

// Against a real server (CORVUS_TEST_REDIS=host:port, skipped otherwise): scripts run.
func TestScriptErrorRealServer(t *testing.T) {
	addr := os.Getenv("CORVUS_TEST_REDIS")
	if addr == "" {
		t.Skip("CORVUS_TEST_REDIS not set")
	}
	script := filepath.Join(t.TempDir(), "waitroom.lua")
	if err := os.WriteFile(script, []byte("return 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := New(addr, "", "", script)
	if err != nil {
		t.Fatal(err)
	}
	defer l.rdb.Close()
	if !l.Ping(context.Background()) {
		t.Fatalf("no server on %s", addr)
	}
	if got := l.ScriptError(context.Background()); got != "" {
		t.Fatalf("real server refuses scripts: %s", got)
	}
}
