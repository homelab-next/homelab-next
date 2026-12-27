// SPDX-License-Identifier: Apache-2.0

package store

import (
	"path/filepath"
	"testing"
	"time"
)

// A new run gets a trace of its own, whatever the caller set; a retry names its parent's. A run
// from before the columns has none and its retry names none.
func TestARunHasATraceAndARetryNamesItsParents(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "orch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	create := func(id, retryOf string) *Job {
		j := &Job{RunID: id, AgentKey: "watcher", Priority: 50, State: StateQueued, CreatedAt: time.Now().UTC(),
			RetryOfRunID: retryOf, TraceID: "set-by-the-caller"}
		if err := s.CreateJob(j); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetJob(id)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	first := create("a", "")
	second := create("b", "a")
	if len(first.TraceID) != 32 || first.ParentTraceID != "" || len(second.TraceID) != 32 ||
		second.TraceID == first.TraceID || second.ParentTraceID != first.TraceID {
		t.Fatalf("%q %q; %q %q", first.TraceID, first.ParentTraceID, second.TraceID, second.ParentTraceID)
	}
	create("old", "")
	// the row as an earlier release wrote it
	if _, err := s.db.Exec(`UPDATE jobs SET trace_id = NULL WHERE run_id = 'old'`); err != nil {
		t.Fatal(err)
	}
	old, err := s.GetJob("old")
	if err != nil || old.TraceID != "" {
		t.Fatalf("%v %q", err, old.TraceID)
	}
	if child := create("c", "old"); child.TraceID == "" || child.ParentTraceID != "" {
		t.Fatalf("%q %q", child.TraceID, child.ParentTraceID)
	}
}
