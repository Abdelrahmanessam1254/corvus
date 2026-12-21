package alerts

import (
	"context"
	"strings"
	"testing"
	"time"

	"corvus/control/internal/live"
)

// A store that answers but cannot run the access queue script (no Lua engine): a critical
// alert of its own while a queue is enabled, with the store's reply and what it means
// for visitors; resolved when scripts run again; not raised without an enabled queue.
func TestRedisScriptingAlert(t *testing.T) {
	e, _, _, _ := setup(t)
	ctx := context.Background()
	const noEngine = "ERR Could not find scripting engine 'lua'"
	reply := noEngine
	rooms := []live.Stats{{Name: "sale", Available: false, Capacity: 10}}
	e.Src.Rooms = func(context.Context) []live.Stats { return rooms }
	e.Src.RedisUp = func(context.Context) bool { return true }
	e.Src.RedisScript = func(context.Context) string { return reply }

	now := time.Now()
	evalWait(e, ctx, now)
	act := e.Active()
	if len(act) != 1 || act[0].Rule != "redis_scripting" || act[0].Severity != "critical" {
		t.Fatalf("active: %+v", act)
	}
	for _, want := range []string{noEngine, "do not queue", "fail open", "fail closed"} {
		if !strings.Contains(act[0].Text, want) {
			t.Errorf("text lacks %q: %s", want, act[0].Text)
		}
	}
	if link("https://c.example", "redis_scripting") != "https://c.example/waitrooms" {
		t.Error("link")
	}
	for _, lang := range []string{"ko", "en"} {
		tr := texts[lang]
		if tr["redis_scripting"] == "" || !strings.Contains(tr["redis_scriptingText"], "%s") {
			t.Errorf("%s texts: %q / %q", lang, tr["redis_scripting"], tr["redis_scriptingText"])
		}
	}

	reply = ""
	evalWait(e, ctx, now.Add(10*time.Second))
	evalWait(e, ctx, now.Add(20*time.Second))
	if left := e.Active(); len(left) != 0 {
		t.Fatalf("still active: %+v", left)
	}

	// A store that does not answer (down, wrong password, loading its data) is
	// redis_down alone, whatever error reply the script check got.
	up := false
	e.Src.RedisUp = func(context.Context) bool { return up }
	reply = "WRONGPASS invalid username-password pair or user is disabled."
	evalWait(e, ctx, now.Add(22*time.Second))
	act = e.Active()
	if len(act) != 1 || act[0].Rule != "redis_down" {
		t.Fatalf("store not answering: want redis_down only, got %+v", act)
	}
	up, reply = true, ""
	evalWait(e, ctx, now.Add(24*time.Second))
	evalWait(e, ctx, now.Add(26*time.Second))
	if left := e.Active(); len(left) != 0 {
		t.Fatalf("still active: %+v", left)
	}

	// no enabled queue: nothing depends on scripts
	reply, rooms = noEngine, nil
	evalWait(e, ctx, now.Add(30*time.Second))
	if left := e.Active(); len(left) != 0 {
		t.Fatalf("alert without a queue: %+v", left)
	}
}
