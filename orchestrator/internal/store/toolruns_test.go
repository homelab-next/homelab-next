// SPDX-License-Identifier: Apache-2.0

package store

import (
	"strings"
	"testing"
	"time"
)

// The read behind the tool error gauges costs the newest jobs, never a scan of all of them.
func TestEachFinishedToolRun_UsesItsIndex(t *testing.T) {
	s := openTest(t)
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN `+finishedToolRuns, 5000, time.Now().UTC().Format(time.RFC3339Nano))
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
	got := strings.Join(plan, "; ")
	t.Log(got)
	if !strings.HasPrefix(got, "SEARCH jobs USING INDEX idx_jobs_seq (seq>?)") || strings.Contains(got, "SCAN") || strings.Contains(got, "TEMP B-TREE") {
		t.Errorf("query plan: %s", got)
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
