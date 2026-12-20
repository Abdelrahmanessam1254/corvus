package scenario

import (
	"context"
	"time"

	"corvus/control/internal/autoban"
	"corvus/control/internal/store"
)

// onBlackholeS is how long a client that made a hit in mode on is not counted again by
// the gateway (it is banned meanwhile; the gateway makes it at least two windows).
const onBlackholeS = 300

// gwScenario is one scenario as the gateway gets it (corvus/scenario.lua).
type gwScenario struct {
	K  string `json:"k"`
	ID string `json:"id"`
	M  string `json:"m"` // sim | on
	T  int    `json:"t"`
	W  int    `json:"w"`
	D  int    `json:"d"`
	B  int    `json:"b"`
}

// GatewayPayload is "scn" of PUT /bans.
type GatewayPayload struct {
	V      int      `json:"v"`
	Exempt []string `json:"exempt"`
	// Exclude: the hosts and paths left out of bad behaviour
	// (autoban.Settings.BadBehaviourExclude), left out of the scenarios too
	Exclude []string     `json:"exclude,omitempty"`
	S       []gwScenario `json:"s"`
}

// GatewayConfig renders the settings for the gateway. Scenarios that are off are left
// out; one that is on is sent as sim while automatic bans are off (ab.Enabled), the
// switch that turns every automatic ban off. Loopback and the networks automatic bans
// exempt are never counted, nor are the hosts and paths left out of bad behaviour
// (whether bad behaviour is on or not: an app that keeps getting 404 there is not probing).
func GatewayConfig(set Settings, ab autoban.Settings) GatewayPayload {
	p := GatewayPayload{V: 1, Exempt: autoban.EncodeNets(append([]string{"127.0.0.0/8", "::1/128"}, ab.Exempt...)), S: []gwScenario{}}
	if len(ab.BadBehaviourExclude) > 0 {
		p.Exclude = append([]string(nil), ab.BadBehaviourExclude...)
	}
	for _, e := range set.All() {
		d, _ := Lookup(e.ID)
		g := gwScenario{K: d.Key, ID: d.ID, T: e.Threshold, W: e.WindowS, D: e.DurationS}
		switch {
		case e.Mode == ModeOff:
			continue
		case e.Mode == ModeOn && ab.Enabled:
			g.M, g.B = "on", onBlackholeS
		default:
			// one would-be ban per the ban it would have made
			g.M, g.B = "sim", e.DurationS
		}
		p.S = append(p.S, g)
	}
	return p
}

// Hooks connect the scenarios to the automatic bans (autoban.ScenarioHooks).
type Hooks struct {
	Store *store.Store
	Stats *Poller // may be nil
}

// GatewayConfig implements autoban.ScenarioHooks.
func (h Hooks) GatewayConfig(ctx context.Context, ab autoban.Settings) any {
	return GatewayConfig(Load(ctx, h.Store), ab)
}

// Policy implements autoban.ScenarioHooks: a hit bans while its scenario is on.
func (h Hooks) Policy(ctx context.Context, id string) (bool, int) {
	e, ok := Load(ctx, h.Store).Effective(id)
	if !ok {
		return false, 0
	}
	return e.Mode == ModeOn, e.DurationS
}

// Enforced implements autoban.ScenarioHooks: counts the ban (mode on).
func (h Hooks) Enforced(ctx context.Context, hit autoban.Hit, now time.Time) {
	if h.Stats != nil {
		h.Stats.NoteEnforced(ctx, hit, now)
	}
}
