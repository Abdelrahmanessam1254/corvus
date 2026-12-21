package main

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeScriptStore struct {
	mu    sync.Mutex
	up    bool
	reply string
	evals int
}

func (f *fakeScriptStore) Ping(context.Context) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.up
}

func (f *fakeScriptStore) ScriptError(context.Context) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.evals++
	return f.reply
}

func (f *fakeScriptStore) set(up bool, reply string) {
	f.mu.Lock()
	f.up, f.reply = up, reply
	f.mu.Unlock()
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// A store that answers but refuses scripts is an error in the log as soon as it answers
// (1.10.12 to 1.12.0 said nothing and the access queue let everyone in), once, not at
// every check; scripts running again is logged too; nothing while it is unreachable.
func TestWatchRedisScripting(t *testing.T) {
	var log syncBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	const noEngine = "ERR Could not find scripting engine 'lua'"
	f := &fakeScriptStore{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { watchRedisScripting(ctx, f, true, time.Millisecond); close(done) }()
	waitLog := func(what string, cond func(string) bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond(log.String()) {
			if time.Now().After(deadline) {
				t.Fatalf("%s; log:\n%s", what, log.String())
			}
			time.Sleep(time.Millisecond)
		}
	}

	// not reachable yet: nothing asked, nothing said
	time.Sleep(20 * time.Millisecond)
	if f.evals != 0 || log.String() != "" {
		t.Fatalf("unreachable store: %d scripts, log %q", f.evals, log.String())
	}

	f.set(true, noEngine)
	waitLog("no error for a store without a Lua engine", func(s string) bool { return strings.Contains(s, "level=ERROR") })
	time.Sleep(20 * time.Millisecond) // more checks: still one line
	out := log.String()
	if n := strings.Count(out, "level=ERROR"); n != 1 {
		t.Fatalf("%d error lines, want 1:\n%s", n, out)
	}
	for _, want := range []string{"ACCESS QUEUES DO NOT QUEUE", "scripting engine", "fail open", "fail closed", "valkey-lua"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}

	f.set(true, "")
	waitLog("recovery not logged", func(s string) bool { return strings.Contains(s, "runs Lua scripts again") })

	// unreachable in between changes nothing; refusing again is a new error
	f.set(false, noEngine)
	time.Sleep(10 * time.Millisecond)
	f.set(true, noEngine)
	waitLog("second refusal not logged", func(s string) bool { return strings.Count(s, "level=ERROR") == 2 })

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("watcher did not stop")
	}
}

// A healthy store: one INFO line, no error (the upgrade test allows no ERROR line).
func TestWatchRedisScriptingHealthy(t *testing.T) {
	var log syncBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	f := &fakeScriptStore{up: true}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { watchRedisScripting(ctx, f, false, time.Millisecond); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(log.String(), "access queue store runs Lua scripts") {
		if time.Now().After(deadline) {
			t.Fatalf("no line; log:\n%s", log.String())
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
	if out := log.String(); strings.Contains(out, "level=ERROR") || strings.Count(out, "runs Lua scripts") != 1 {
		t.Fatalf("log:\n%s", out)
	}
	// the external store's message names what to check there
	if m := redisScriptingMessage(false); !strings.Contains(m, "CORVUS_REDIS_HOST") || strings.Contains(m, "this image") {
		t.Fatalf("external message: %s", m)
	}
}
