// Package scenario holds the behaviour scenarios (ADR-007): what one client does over
// several requests, counted by the gateway (gateway/lua/corvus/scenario.lua). M1 ships
// two built-in scenarios. Each starts in simulation: the gateway counts and samples
// would-be bans and nothing is banned until the operator switches the scenario on.
//
//   - builtin.go   the definitions and their defaults
//   - settings.go  the operator's settings (meta "scenarios") and their limits
//   - compile.go   the settings as the gateway gets them (PUT /bans "scn") and the
//     hooks the automatic bans use (autoban.ScenarioHooks)
//   - stats.go     the gateway's counters and samples (status port /scenarios)
package scenario

// Defaults are a scenario's editable numbers.
type Defaults struct {
	Threshold int `json:"threshold"`  // distinct values within the window
	WindowS   int `json:"window_s"`   // window (seconds)
	DurationS int `json:"duration_s"` // first ban (seconds); repeat offenses double it
}

// Def is a built-in scenario. Its match is fixed (a predicate in the gateway).
type Def struct {
	ID          string   `json:"id"`           // "corvus/http-probing"
	Key         string   `json:"key"`          // the gateway's key ("p")
	Name        string   `json:"name"`         // "http-probing"
	ExceptionID string   `json:"exception_id"` // the security exception skip id
	Match       string   `json:"match"`        // what counts (for the console and the docs)
	Count       string   `json:"count"`        // what is counted
	Defaults    Defaults `json:"defaults"`
}

// Builtins are the scenarios of this version, in display order.
var Builtins = []Def{
	{
		ID: "corvus/http-probing", Key: "p", Name: "http-probing", ExceptionID: "scenario:http-probing",
		Match:    "the upstream answered 400, 403 or 404 for a path that is not a static asset",
		Count:    "distinct paths",
		Defaults: Defaults{Threshold: 15, WindowS: 30, DurationS: 900},
	},
	{
		ID: "corvus/sensitive-files", Key: "f", Name: "sensitive-files", ExceptionID: "scenario:sensitive-files",
		Match:    "a request for a dotfile or a path scanners look for (attack-pattern categories dotfile and scanner), any status",
		Count:    "distinct paths",
		Defaults: Defaults{Threshold: 3, WindowS: 60, DurationS: 14400},
	},
}

// Lookup returns the built-in scenario id.
func Lookup(id string) (Def, bool) {
	for _, d := range Builtins {
		if d.ID == id {
			return d, true
		}
	}
	return Def{}, false
}

// byKey returns the built-in scenario of a gateway key.
func byKey(k string) (Def, bool) {
	for _, d := range Builtins {
		if d.Key == k {
			return d, true
		}
	}
	return Def{}, false
}
