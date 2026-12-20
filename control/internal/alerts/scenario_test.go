package alerts

import (
	"context"
	"strings"
	"testing"
	"time"
)

type fakePressure struct{ ev, dr, er int64 }

func (f *fakePressure) Pressure(time.Duration, time.Time) (int64, int64, int64) {
	return f.ev, f.dr, f.er
}

// Behaviour scenarios that lose detections (full memory, the per-minute cap, errors)
// raise scenario_pressure.
func TestScenarioPressureAlert(t *testing.T) {
	e, _, h, _ := setup(t)
	ctx := context.Background()
	now := time.Now()
	f := &fakePressure{}
	e.Src.Scenarios = f
	evalWait(e, ctx, now)
	if h.n() != 0 {
		t.Fatalf("alert without pressure: %d", h.n())
	}
	f.ev, f.dr, f.er = 40, 2, 1
	evalWait(e, ctx, now)
	if h.n() != 1 {
		t.Fatalf("want one scenario_pressure alert, got %d", h.n())
	}
	att := h.msgs[0]["attachments"].([]any)[0].(map[string]any)
	if !strings.Contains(att["title"].(string), "Behaviour scenarios missed detections") ||
		!strings.Contains(att["text"].(string), "40 counters pushed out") || !strings.Contains(att["text"].(string), "1 scenario errors") {
		t.Fatalf("payload: %v", att)
	}
	if act := e.Active(); len(act) != 1 || act[0].Rule != "scenario_pressure" {
		t.Fatalf("active: %+v", act)
	}
	s := DefaultSettings()
	r := s.Rules["scenario_pressure"]
	if !r.Enabled || r.Severity != "warning" || r.Threshold != 1 || r.WindowS != 300 {
		t.Errorf("defaults: %+v", r)
	}
	r.WindowS = 2 * 86400
	s.Rules["scenario_pressure"] = r
	if err := s.Validate(); err == nil {
		t.Error("a window longer than the kept day accepted")
	}
}
