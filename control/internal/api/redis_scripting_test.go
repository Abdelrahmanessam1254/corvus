package api

import (
	"bufio"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"corvus/control/internal/live"
)

// scriptStore is a minimal store for the client: +OK, +PONG, and a settable EVAL reply.
func scriptStore(t *testing.T, eval *atomic.Value) *live.Live {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					head, err := br.ReadString('\n')
					if err != nil || !strings.HasPrefix(head, "*") {
						return
					}
					n, _ := strconv.Atoi(strings.TrimSpace(head[1:]))
					cmd := ""
					for i := 0; i < n; i++ {
						l, err := br.ReadString('\n')
						if err != nil {
							return
						}
						size, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(l, "$")))
						buf := make([]byte, size+2)
						if _, err := io.ReadFull(br, buf); err != nil {
							return
						}
						if i == 0 {
							cmd = strings.ToUpper(string(buf[:size]))
						}
					}
					reply := "+OK\r\n"
					switch cmd {
					case "HELLO":
						reply = "-ERR unknown command 'HELLO'\r\n"
					case "PING":
						reply = "+PONG\r\n"
					case "EVAL", "EVALSHA":
						reply = eval.Load().(string)
					}
					if _, err := io.WriteString(c, reply); err != nil {
						return
					}
				}
			}()
		}
	}()
	script := filepath.Join(t.TempDir(), "waitroom.lua")
	if err := os.WriteFile(script, []byte("return 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := live.New(ln.Addr().String(), "corvus", "pw", script)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// A store that answers but refuses scripts (the built-in Valkey of 1.10.12 to 1.12.0 had
// no Lua engine) is not "connected and fine": the overview and /metrics say so.
func TestRedisScriptingInOverviewAndMetrics(t *testing.T) {
	e := newFullEnv(t)
	t.Cleanup(func() { tokenTouched.Range(func(k, _ any) bool { tokenTouched.Delete(k); return true }) })
	var eval atomic.Value
	eval.Store(":1\r\n")
	e.s.Live = scriptStore(t, &eval)
	tok, _ := e.createToken("prom", "viewer", 0)
	metric := func() string {
		t.Helper()
		w, _ := e.do("GET", "/metrics", nil, withBearer(tok))
		_, samples := parseProm(t, w.Body.String())
		for _, s := range samples {
			if s.name == "corvus_redis_scripting_ok" {
				return s.value
			}
		}
		t.Fatalf("no corvus_redis_scripting_ok:\n%s", grepLines(w.Body.String(), "redis"))
		return ""
	}

	m := e.must(200, "GET", "/api/overview", nil)
	if m["redis"] != true || m["redis_scripting"] != true {
		t.Fatalf("healthy store: redis=%v redis_scripting=%v", m["redis"], m["redis_scripting"])
	}
	if _, has := m["redis_error"]; has {
		t.Fatalf("redis_error on a healthy store: %v", m["redis_error"])
	}
	if v := metric(); v != "1" {
		t.Fatalf("metric on a healthy store: %s", v)
	}

	const noEngine = "ERR Could not find scripting engine 'lua'"
	eval.Store("-" + noEngine + "\r\n")
	m = e.must(200, "GET", "/api/overview", nil)
	if m["redis"] != true || m["redis_scripting"] != false || m["redis_error"] != noEngine {
		t.Fatalf("no Lua engine: redis=%v redis_scripting=%v redis_error=%v", m["redis"], m["redis_scripting"], m["redis_error"])
	}
	if v := metric(); v != "0" {
		t.Fatalf("metric without a Lua engine: %s", v)
	}

	// unreachable: "redis" false, and scripting is not claimed to work
	e.s.Live = nil
	m = e.must(200, "GET", "/api/overview", nil)
	if m["redis"] != false || m["redis_scripting"] != false {
		t.Fatalf("no store: redis=%v redis_scripting=%v", m["redis"], m["redis_scripting"])
	}
	if _, has := m["redis_error"]; has {
		t.Fatalf("redis_error without a store: %v", m["redis_error"])
	}
}
