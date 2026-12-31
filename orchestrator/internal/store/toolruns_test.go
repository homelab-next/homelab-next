// SPDX-License-Identifier: Apache-2.0

package store

import (
	"strings"
	"testing"
	"time"
)

// The reads behind the agents' gauges cost the newest jobs, never a scan of all of them.
func TestFinishedRunReads_UseTheIndex(t *testing.T) {
	s := openTest(t)
	for name, query := range map[string]string{"tool runs": finishedToolRuns, "largest prompts": largestPrompts, "acceptance records": finishedAcceptances} {
		got := queryPlan(t, s, query, 5000, time.Now().UTC().Format(time.RFC3339Nano))
		t.Log(name, got)
		if !strings.HasPrefix(got, "SEARCH jobs USING INDEX idx_jobs_seq (seq>?)") || strings.Contains(got, "SCAN") {
			t.Errorf("%s: query plan: %s", name, got)
		}
		if name != "largest prompts" && strings.Contains(got, "TEMP B-TREE") {
			t.Errorf("%s: query plan sorts: %s", name, got)
		}
	}
}

func queryPlan(t *testing.T, s *Store, query string, args ...any) string {
	t.Helper()
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN `+query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	return strings.Join(plan, "; ")
}

func TestLargestPrompts_PerAgentOfItsFinishedRuns(t *testing.T) {
	s := openTest(t)
	for _, r := range []struct {
		id, agent string
		largest   int
		done      bool
	}{
		{"a1", "alpha", 90000, true},
		{"a2", "alpha", 40000, true},
		{"b1", "beta", 0, true},       // recorded none
		{"c1", "gamma", 70000, false}, // still running
	} {
		mkJob(t, s, r.id, r.agent, StateRunning)
		if r.largest > 0 {
			if err := s.UpdateCallSizing(r.id, CallSizing{MaxCallPromptTokens: intp(r.largest)}); err != nil {
				t.Fatal(err)
			}
		}
		if r.done {
			if err := s.UpdateState(r.id, StateRunning, StateDone); err != nil {
				t.Fatal(err)
			}
		}
	}
	got, err := s.LargestPrompts(time.Now().Add(-time.Hour), 100)
	if err != nil || len(got) != 1 || got["alpha"] != 90000 {
		t.Errorf("got %v, %v", got, err)
	}
	if got, err := s.LargestPrompts(time.Now().Add(time.Hour), 100); err != nil || len(got) != 0 {
		t.Errorf("runs before the window: %v, %v", got, err)
	}
}

func TestEachFinishedToolRun_NewestFirstWithinTheLimit(t *testing.T) {
	s := openTest(t)
	for _, id := range []string{"a", "b", "c"} {
		mkJob(t, s, id, "agent-"+id, StateRunning)
		if err := s.UpdateToolCalls(id, 1, 0, "entries-"+id); err != nil {
			t.Fatal(err)
		}
		if err := s.UpdateState(id, StateRunning, StateDone); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	if err := s.EachFinishedToolRun(time.Now().Add(-time.Hour), 2, func(agent, entries string) {
		got = append(got, agent+"="+entries)
	}); err != nil {
		t.Fatal(err)
	}
	if want := "agent-c=entries-c agent-b=entries-b"; strings.Join(got, " ") != want {
		t.Errorf("got %v, want %s", got, want)
	}
}

func TestEachFinishedAcceptance_OnlyFinishedRunsWithARecord(t *testing.T) {
	s := openTest(t)
	for _, r := range []struct {
		id, agent, record string
		done              bool
	}{
		{"a1", "alpha", `{"state":"accepted"}`, true},
		{"a2", "alpha", `{"state":"rejected"}`, true},
		{"b1", "beta", "", true},                       // no contract
		{"c1", "gamma", `{"state":"accepted"}`, false}, // still running
	} {
		mkJob(t, s, r.id, r.agent, StateRunning)
		if err := s.UpdateAcceptance(r.id, r.record); err != nil {
			t.Fatal(err)
		}
		if r.done {
			if err := s.UpdateState(r.id, StateRunning, StateDone); err != nil {
				t.Fatal(err)
			}
		}
	}
	read := func(since time.Time, limit int) string {
		t.Helper()
		var got []string
		if err := s.EachFinishedAcceptance(since, limit, func(agent, record string) { got = append(got, agent+record) }); err != nil {
			t.Fatal(err)
		}
		return strings.Join(got, " ")
	}
	if got := read(time.Now().Add(-time.Hour), 100); got != `alpha{"state":"rejected"} alpha{"state":"accepted"}` {
		t.Errorf("got %s", got)
	}
	if got := read(time.Now().Add(time.Hour), 100); got != "" {
		t.Errorf("runs before the window: %s", got)
	}
}
