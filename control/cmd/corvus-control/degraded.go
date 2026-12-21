package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"corvus/control/internal/deploy"
	"corvus/control/internal/store"
)

// fallbackDeployer is the part of deploy.Deployer the boot-failure policy uses.
type fallbackDeployer interface {
	Fallback(ctx context.Context, failed string, reason string) (*store.ConfigVersion, error)
	SafeMode(ctx context.Context, failed string, reason string) (*store.ConfigVersion, error)
}

// gatewayBootFailure is the gateway supervisor's policy for a gateway that exits right
// after starting (for example bind() on a port that another program holds; `openresty
// -t` does not open sockets, so such a configuration deploys fine and fails at boot):
//   - 1st and 2nd failure: retry the same configuration (a port held briefly, e.g. by a
//     container that starts at the same time, gets two more tries);
//   - 3rd: fall back to the newest earlier configuration that passes the test, recorded
//     as an automatic rollback (Fallback, which ends in safe mode when none is left);
//   - 4th: safe mode (default server only), unless the fallback already was;
//   - later: keep retrying with backoff; the console stays available to fix the settings.
//
// version is the version directory the gateway failed with: when another one is live by
// the time the policy acts (a deployment from the console), the switch is abandoned
// (deploy.ErrLiveChanged) and that deployment starts the count again. Automatic
// fallbacks are not kept across restarts: the next start tries the stored settings.
func gatewayBootFailure(ctx context.Context, dep fallbackDeployer) func(failures int, version string) bool {
	safe := false
	return func(failures int, version string) bool {
		var v *store.ConfigVersion
		var err error
		switch {
		case failures < 3:
			safe = false
			return false
		case failures == 3:
			v, err = dep.Fallback(ctx, version, "the gateway did not start with the active configuration")
		case failures == 4 && !safe:
			v, err = dep.SafeMode(ctx, version, "the gateway did not start with an earlier configuration either")
		default:
			return false
		}
		if errors.Is(err, deploy.ErrLiveChanged) {
			slog.Info("gateway fallback abandoned: a new configuration was deployed meanwhile")
			return false
		}
		if err != nil {
			slog.Error("gateway fallback failed", "err", err)
			return false
		}
		safe = deploy.IsSafeMode(v)
		return true
	}
}

// scriptChecker is the part of live.Live that watchRedisScripting uses.
type scriptChecker interface {
	Ping(ctx context.Context) bool
	ScriptError(ctx context.Context) string
}

// redisScriptingInterval is how often the store is asked to run a script.
var redisScriptingInterval = 30 * time.Second

// redisScriptingMessage is the log line for a store that answers but refuses scripts.
func redisScriptingMessage(embedded bool) string {
	msg := "ACCESS QUEUES DO NOT QUEUE: the access queue store cannot run Lua scripts (EVAL), so every access queue " +
		"applies its failure policy: rooms that fail open let every visitor in, rooms that fail closed refuse everyone; "
	if embedded {
		return msg + "the built-in Valkey has no Lua engine: this image lacks the valkey-lua module " +
			"(/usr/lib/valkey/modules/lua.so, CORVUS_REDIS_LUA_MODULE); use an official image newer than 1.12.0"
	}
	return msg + "check that the server at CORVUS_REDIS_HOST has Lua scripting (a Valkey packaged without it needs its " +
		"Lua module loaded: loadmodule) and that the user may run EVAL and EVALSHA"
}

// watchRedisScripting asks the access queue store to run a script once it answers, and
// again every interval, and logs when the answer changes: an error while the store
// refuses scripts (at startup and whenever that begins), a line when scripts run. It
// never stops the gateway: a queue that does not queue is reported (here, in the
// console and as the redis_scripting alert), not turned into an outage of every site.
// A store that cannot be reached is not its business (see startRedis, redis_down).
func watchRedisScripting(ctx context.Context, lv scriptChecker, embedded bool, interval time.Duration) {
	const unknown, ok, broken = 0, 1, 2
	state, wait := unknown, min(interval, 2*time.Second) // until the first answer: every 2 s
	for {
		if lv.Ping(ctx) {
			wait = interval
			reply := lv.ScriptError(ctx)
			switch {
			case reply != "" && state != broken:
				state = broken
				slog.Error(redisScriptingMessage(embedded), "reply", reply)
			case reply == "" && state != ok:
				if state == broken {
					slog.Info("access queue store runs Lua scripts again")
				} else {
					slog.Info("access queue store runs Lua scripts", "embedded", embedded)
				}
				state = ok
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// redisStarter is the part of gateway.Redis that startRedis uses.
type redisStarter interface {
	Start(ctx context.Context) error
	Supervised() bool
}

// redisRetryFirst and redisRetryMax bound the delay between attempts to start Redis.
var redisRetryFirst, redisRetryMax = 5 * time.Second, 2 * time.Minute

// startRedis starts the embedded Redis without making it a reason to stop: until it is
// up, access queues apply their fail policy (open or closed) and the console reports
// Redis as down. A failed Start leaves nothing running (the process it started is
// ended, whatever the error), and the supervisor that restarts Redis only runs once a
// start succeeded, so starting is retried with a growing delay until then.
func startRedis(ctx context.Context, rd redisStarter) {
	err := rd.Start(ctx)
	if err == nil {
		return
	}
	slog.Error("embedded redis unavailable; access queues apply their fail policy until it is up", "err", err)
	go func() {
		backoff := redisRetryFirst
		for !rd.Supervised() {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			err := rd.Start(ctx)
			if err == nil {
				slog.Info("embedded redis started after retrying")
				return
			}
			if ctx.Err() != nil {
				return
			}
			slog.Error("embedded redis still unavailable", "err", err, "retry_in", backoff)
			backoff = min(backoff*2, redisRetryMax)
		}
	}()
}
