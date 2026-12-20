package api

import (
	"errors"
	"net/http"
	"time"

	"corvus/control/internal/autoban"
	"corvus/control/internal/scenario"
	"corvus/control/internal/validate"
)

// ------------------------------------------------------------------ behaviour scenarios
//
// GET  /api/scenarios                 definitions, settings, counts, samples (any role)
// PUT  /api/scenarios/{name}          mode, threshold, window_s, duration_s (operator)
// POST /api/scenarios/{name}/reset    back to the defaults, simulation included (operator)
// {name} is the scenario's name without "corvus/" (http-probing, sensitive-files).

type scenarioView struct {
	scenario.Def
	Settings scenario.Effective `json:"settings"`
	Stats    scenario.Counts    `json:"stats"`
	Samples  []scenario.Sample  `json:"samples"`
}

type scenarioLimits struct {
	Threshold [2]int `json:"threshold"`
	WindowS   [2]int `json:"window_s"`
	DurationS [2]int `json:"duration_s"`
}

type scenariosResponse struct {
	Scenarios      []scenarioView              `json:"scenarios"`
	AutobanEnabled bool                        `json:"autoban_enabled"`
	Limits         scenarioLimits              `json:"limits"`
	Evictions      map[string]int64            `json:"evictions"`
	Errors         map[string]int64            `json:"errors"`
	Hits           map[string]map[string]int64 `json:"hits"`
	// What the gateway lost in the last 24 hours (the console's footer).
	Evictions24h int64      `json:"evictions_24h"`
	Dropped24h   int64      `json:"dropped_24h"`
	Errors24h    int64      `json:"errors_24h"`
	LastPoll     *time.Time `json:"last_poll"`
	PollError    string     `json:"poll_error,omitempty"`
}

func (s *Server) listScenarios(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now()
	set := scenario.Load(ctx, s.Store)
	out := scenariosResponse{
		Scenarios:      []scenarioView{},
		AutobanEnabled: autoban.Load(ctx, s.Store).Enabled,
		Limits: scenarioLimits{
			Threshold: [2]int{scenario.MinThreshold, scenario.MaxThreshold},
			WindowS:   [2]int{scenario.MinWindowS, scenario.MaxWindowS},
			DurationS: [2]int{scenario.MinDurationS, scenario.MaxDurationS},
		},
		Evictions: map[string]int64{}, Errors: map[string]int64{}, Hits: map[string]map[string]int64{},
	}
	var counts map[string]scenario.Counts
	if s.Scenarios != nil {
		counts = s.Scenarios.Counts(ctx, now)
		t := s.Scenarios.Totals()
		out.Evictions, out.Errors, out.Hits = t.Evictions, t.Errors, t.Hits
		out.Evictions24h, out.Dropped24h, out.Errors24h = s.Scenarios.Pressure(24*time.Hour, now)
		if at, perr := s.Scenarios.LastPoll(); !at.IsZero() {
			out.LastPoll, out.PollError = &at, perr
		}
	}
	for _, d := range scenario.Builtins {
		e, _ := set.Effective(d.ID)
		v := scenarioView{Def: d, Settings: e, Stats: counts[d.ID], Samples: []scenario.Sample{}}
		if s.Scenarios != nil {
			v.Samples = s.Scenarios.Samples(d.ID)
		}
		out.Scenarios = append(out.Scenarios, v)
	}
	writeJSON(w, 200, out)
}

// scenarioFor returns the built-in scenario named in the path, or answers 404.
func scenarioFor(w http.ResponseWriter, r *http.Request) (scenario.Def, bool) {
	d, ok := scenario.Lookup("corvus/" + r.PathValue("name"))
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "no such scenario")
	}
	return d, ok
}

func (s *Server) putScenario(w http.ResponseWriter, r *http.Request) {
	d, ok := scenarioFor(w, r)
	if !ok {
		return
	}
	var in struct {
		Mode      *string `json:"mode"`
		Threshold *int    `json:"threshold"`
		WindowS   *int    `json:"window_s"`
		DurationS *int    `json:"duration_s"`
	}
	if !decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	set := scenario.Load(ctx, s.Store)
	before, _ := set.Effective(d.ID)
	after := before
	if in.Mode != nil {
		after.Mode = *in.Mode
	}
	if in.Threshold != nil {
		after.Threshold = *in.Threshold
	}
	if in.WindowS != nil {
		after.WindowS = *in.WindowS
	}
	if in.DurationS != nil {
		after.DurationS = *in.DurationS
	}
	if err := scenario.Validate(after); err != nil {
		field := "scenario"
		var fe *scenario.FieldError
		if errors.As(err, &fe) {
			field = fe.Field
		}
		fail(w, validate.Errors{{Field: field, Code: "invalid", Message: err.Error()}})
		return
	}
	set.Set(after)
	if err := scenario.Save(ctx, s.Store, set); err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "scenario.update", "scenario:"+d.ID, map[string]any{"before": before, "after": after})
	if s.AutoBan != nil {
		s.AutoBan.Trigger()
	}
	writeJSON(w, 200, after)
}

func (s *Server) resetScenario(w http.ResponseWriter, r *http.Request) {
	d, ok := scenarioFor(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	set := scenario.Load(ctx, s.Store)
	before, _ := set.Effective(d.ID)
	set.Reset(d.ID)
	if err := scenario.Save(ctx, s.Store, set); err != nil {
		fail(w, err)
		return
	}
	after, _ := set.Effective(d.ID)
	s.audit(r, "scenario.reset", "scenario:"+d.ID, map[string]any{"before": before, "after": after})
	if s.AutoBan != nil {
		s.AutoBan.Trigger()
	}
	writeJSON(w, 200, after)
}
