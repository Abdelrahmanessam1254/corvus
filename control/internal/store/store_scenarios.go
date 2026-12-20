package store

import (
	"context"
	"time"
)

// ------------------------------------------------------------------ behaviour scenario stats

// ScenarioStat is the number of hits of a behaviour scenario on a day (UTC, "2006-01-02")
// in a mode: "sim" (would have banned) or "on" (banned).
type ScenarioStat struct {
	Day      string `json:"day"`
	Scenario string `json:"scenario"`
	Mode     string `json:"mode"`
	Hits     int64  `json:"hits"`
}

// ScenarioDay is the day key of t (UTC).
func ScenarioDay(t time.Time) string { return t.UTC().Format("2006-01-02") }

// AddScenarioStats adds n hits to the day's count of scenario in mode.
func (s *Store) AddScenarioStats(ctx context.Context, day, scenario, mode string, n int64) error {
	if n <= 0 {
		return nil
	}
	_, err := s.q.ExecContext(ctx, `INSERT INTO scenario_stats(day, scenario, mode, hits) VALUES (?,?,?,?)
		ON CONFLICT(day, scenario, mode) DO UPDATE SET hits = scenario_stats.hits + excluded.hits`, day, scenario, mode, n)
	return err
}

// ScenarioStats lists the counts from day since on, oldest first.
func (s *Store) ScenarioStats(ctx context.Context, since string) ([]ScenarioStat, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT day, scenario, mode, hits FROM scenario_stats WHERE day >= ? ORDER BY day, scenario, mode`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScenarioStat{}
	for rows.Next() {
		var st ScenarioStat
		if err := rows.Scan(&st.Day, &st.Scenario, &st.Mode, &st.Hits); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// PruneScenarioStats removes the counts of days before day.
func (s *Store) PruneScenarioStats(ctx context.Context, before string) error {
	_, err := s.q.ExecContext(ctx, `DELETE FROM scenario_stats WHERE day < ?`, before)
	return err
}
