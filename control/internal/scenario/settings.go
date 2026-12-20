package scenario

import (
	"context"
	"encoding/json"
	"fmt"

	"corvus/control/internal/store"
)

// Modes.
const (
	ModeOff      = "off"      // not counted
	ModeSimulate = "simulate" // counted and sampled, never banned (the default)
	ModeOn       = "on"       // hits ban (while automatic bans are on)
)

// Limits of the editable numbers (the console mirrors them, web/src/lib/scenarios.ts).
const (
	MinThreshold, MaxThreshold = 2, 500
	MinWindowS, MaxWindowS     = 10, 3600
	MinDurationS, MaxDurationS = 60, 30 * 86400
)

// Override is what the operator changed of a scenario; a zero value keeps the default.
type Override struct {
	Mode      string `json:"mode,omitempty"`
	Threshold int    `json:"threshold,omitempty"`
	WindowS   int    `json:"window_s,omitempty"`
	DurationS int    `json:"duration_s,omitempty"`
}

// Settings are stored in meta "scenarios". Overrides of ids this version does not know
// (written by a newer corvus-control) are kept and ignored.
type Settings struct {
	Overrides map[string]Override `json:"overrides"`
}

// Effective is a scenario's setting with the defaults filled in.
type Effective struct {
	ID        string `json:"id"`
	Mode      string `json:"mode"`
	Threshold int    `json:"threshold"`
	WindowS   int    `json:"window_s"`
	DurationS int    `json:"duration_s"`
}

const metaKey = "scenarios"

// Load reads the settings; unreadable or missing settings are the defaults.
func Load(ctx context.Context, st *store.Store) Settings {
	s := Settings{Overrides: map[string]Override{}}
	if v, _ := st.GetMeta(ctx, metaKey); v != "" {
		_ = json.Unmarshal([]byte(v), &s)
	}
	if s.Overrides == nil {
		s.Overrides = map[string]Override{}
	}
	return s
}

// Save stores the settings.
func Save(ctx context.Context, st *store.Store, s Settings) error {
	if s.Overrides == nil {
		s.Overrides = map[string]Override{}
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return st.SetMeta(ctx, metaKey, string(raw))
}

// Effective returns the setting of the built-in scenario id (false: unknown id). A stored
// value outside the limits (an older or newer version's) is replaced by the default.
func (s Settings) Effective(id string) (Effective, bool) {
	d, ok := Lookup(id)
	if !ok {
		return Effective{}, false
	}
	e := Effective{ID: id, Mode: ModeSimulate, Threshold: d.Defaults.Threshold, WindowS: d.Defaults.WindowS, DurationS: d.Defaults.DurationS}
	o := s.Overrides[id]
	if o.Mode == ModeOff || o.Mode == ModeSimulate || o.Mode == ModeOn {
		e.Mode = o.Mode
	}
	if o.Threshold >= MinThreshold && o.Threshold <= MaxThreshold {
		e.Threshold = o.Threshold
	}
	if o.WindowS >= MinWindowS && o.WindowS <= MaxWindowS {
		e.WindowS = o.WindowS
	}
	if o.DurationS >= MinDurationS && o.DurationS <= MaxDurationS {
		e.DurationS = o.DurationS
	}
	return e, true
}

// All returns the settings of every built-in scenario, in display order.
func (s Settings) All() []Effective {
	out := make([]Effective, 0, len(Builtins))
	for _, d := range Builtins {
		e, _ := s.Effective(d.ID)
		out = append(out, e)
	}
	return out
}

// Set stores e as the setting of its scenario (after Validate). Values equal to the
// default are stored as the default, so a later change of the default applies to them.
func (s *Settings) Set(e Effective) {
	d, ok := Lookup(e.ID)
	if !ok {
		return
	}
	if s.Overrides == nil {
		s.Overrides = map[string]Override{}
	}
	o := Override{Mode: e.Mode}
	if e.Threshold != d.Defaults.Threshold {
		o.Threshold = e.Threshold
	}
	if e.WindowS != d.Defaults.WindowS {
		o.WindowS = e.WindowS
	}
	if e.DurationS != d.Defaults.DurationS {
		o.DurationS = e.DurationS
	}
	if o.Mode == ModeSimulate {
		o.Mode = ""
	}
	if o == (Override{}) {
		delete(s.Overrides, e.ID)
		return
	}
	s.Overrides[e.ID] = o
}

// Reset returns scenario id to its defaults (simulation included).
func (s *Settings) Reset(id string) { delete(s.Overrides, id) }

// FieldError names the field a Validate error is about.
type FieldError struct {
	Field, Message string
}

func (e *FieldError) Error() string { return e.Field + ": " + e.Message }

// Validate checks a setting against the limits.
func Validate(e Effective) error {
	if _, ok := Lookup(e.ID); !ok {
		return &FieldError{"id", fmt.Sprintf("unknown scenario %q", e.ID)}
	}
	switch e.Mode {
	case ModeOff, ModeSimulate, ModeOn:
	default:
		return &FieldError{"mode", "mode must be off, simulate or on"}
	}
	if e.Threshold < MinThreshold || e.Threshold > MaxThreshold {
		return &FieldError{"threshold", fmt.Sprintf("threshold must be %d-%d", MinThreshold, MaxThreshold)}
	}
	if e.WindowS < MinWindowS || e.WindowS > MaxWindowS {
		return &FieldError{"window_s", fmt.Sprintf("window must be %d-%d seconds", MinWindowS, MaxWindowS)}
	}
	if e.DurationS < MinDurationS || e.DurationS > MaxDurationS {
		return &FieldError{"duration_s", "first ban must be 60 seconds to 30 days"}
	}
	return nil
}
