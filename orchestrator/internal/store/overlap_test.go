// SPDX-License-Identifier: Apache-2.0

package store

import (
	"strings"
	"testing"
	"time"
)

func TestOverlapsAnotherRun(t *testing.T) {
	s := openTest(t)
	start := time.Now()
	add := func(id, agent string, state State, change string) {
		t.Helper()
		mkJob(t, s, id, agent, StateQueued)
		if state == StateQueued {
			return
		}
		if err := s.UpdateState(id, StateQueued, StateRunning); err != nil {
			t.Fatal(err)
		}
		if state == StateDone {
			if err := s.UpdateState(id, StateRunning, StateDone); err != nil {
				t.Fatal(err)
			}
		}
		if change != "" {
			if _, err := s.db.Exec("UPDATE jobs SET "+change+" WHERE run_id = ?", id); err != nil {
				t.Fatal(err)
			}
		}
	}
	ended := func(at time.Time) string { return "finished_at = '" + at.UTC().Format(time.RFC3339Nano) + "'" }
	add("me", "alpha", StateRunning, "")
	for _, tc := range []struct {
		id, agent string
		state     State
		change    string
		want      bool
	}{
		{"other-agent", "beta", StateRunning, "", false},
		{"waiting", "alpha", StateQueued, "", false},
		{"other-lane", "alpha", StateRunning, "shadow = 1 - shadow", false},
		{"ended-before", "alpha", StateDone, ended(start.Add(-time.Second)), false},
		{"ended-during", "alpha", StateDone, ended(start.Add(time.Second)), true},
	} {
		add(tc.id, tc.agent, tc.state, tc.change)
		if got, err := s.OverlapsAnotherRun("me", start); err != nil || got != tc.want {
			t.Fatalf("with %s: %v, %v", tc.id, got, err)
		}
	}
	add("still-going", "beta", StateRunning, "")
	if got, err := s.OverlapsAnotherRun("other-agent", start.Add(time.Hour)); err != nil || !got {
		t.Errorf("a run that is still going: %v, %v", got, err)
	}
	plan := queryPlan(t, s, overlappingRun, "me", start.UTC().Format(time.RFC3339Nano))
	if !strings.Contains(plan, "SEARCH other USING INDEX idx_jobs_seq (seq>?)") || strings.Contains(plan, "SCAN jobs") || strings.Contains(plan, "SCAN other") {
		t.Errorf("query plan: %s", plan)
	}
}
