// Package live reads real-time access queue state from Redis using the same
// atomic script as the gateway (op "stats"), so numbers always agree.
package live

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/redis/go-redis/v9"

	"corvus/control/internal/store"
)

type Stats struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Active    int64  `json:"active"`
	Waiting   int64  `json:"waiting"`
	Capacity  int    `json:"capacity"`
}

type Live struct {
	rdb    *redis.Client
	script *redis.Script
}

func New(addr, user, password, scriptPath string) (*Live, error) {
	src, err := os.ReadFile(scriptPath)
	if err != nil {
		return nil, fmt.Errorf("read access queue script: %w", err)
	}
	rdb := redis.NewClient(&redis.Options{
		Addr: addr, Username: user, Password: password, DialTimeout: 500 * time.Millisecond, ReadTimeout: 500 * time.Millisecond,
		WriteTimeout: 500 * time.Millisecond, MaxRetries: 1,
	})
	return &Live{rdb: rdb, script: redis.NewScript(string(src))}, nil
}

func (l *Live) Room(ctx context.Context, w store.Waitroom) Stats {
	st := Stats{Name: w.Name, Capacity: w.Capacity}
	if l == nil {
		return st
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	p := "corvus:wr:{" + w.Name + "}:"
	res, err := l.script.Run(ctx, l.rdb,
		[]string{p + "active", p + "queue", p + "seen", p + "seq", p + "rate", p + "granted", p + "meta"},
		"stats", "", w.Capacity, w.ActiveTTL*1000, w.GrantTTL*1000, w.QueueTTL*1000, w.AdmitRate, 200).Int64Slice()
	if err != nil || len(res) < 5 {
		return st
	}
	st.Available, st.Waiting, st.Active = true, res[3], res[4]
	return st
}

// Forget deletes a removed access queue's state, so nothing is left behind in Redis
// and a new queue with the same name starts empty.
func (l *Live) Forget(ctx context.Context, name string) error {
	if l == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	p := "corvus:wr:{" + name + "}:"
	return l.rdb.Del(ctx, p+"active", p+"queue", p+"seen", p+"seq", p+"rate", p+"granted", p+"meta").Err()
}

// Ping reports whether Redis is reachable.
func (l *Live) Ping(ctx context.Context) bool {
	if l == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	return l.rdb.Ping(ctx).Err() == nil
}

// ScriptError runs a trivial script on the store, the way the gateway runs the access
// queue script (EVAL as the same user), and returns the store's error reply when it
// refuses: a server without a Lua engine ("ERR Could not find scripting engine 'lua'":
// Valkey packaged with Lua as a separate module that is not loaded), or a user that may
// not run EVAL. Empty when scripts run, and also whenever the store does not answer PING,
// which is what Ping reports: a store that cannot be reached, one that refuses the
// password or the user (WRONGPASS, NOAUTH), one that is still loading its data (LOADING)
// or busy in a script (BUSY). Those are error replies too, but they say nothing about
// scripts. While it is not empty no access queue queues: every room applies its failure
// policy.
func (l *Live) ScriptError(ctx context.Context) string {
	if l == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if l.rdb.Ping(ctx).Err() != nil {
		return ""
	}
	n, err := l.rdb.Eval(ctx, "return 1", nil).Int64()
	if err == nil {
		if n != 1 {
			return fmt.Sprintf("unexpected reply to EVAL: %d", n)
		}
		return ""
	}
	var reply redis.Error // an error reply of the server, not a transport failure
	if errors.As(err, &reply) {
		return reply.Error()
	}
	return ""
}
