// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/metrics"
	"github.com/homelab-next/homelab-next/orchestrator/internal/queue"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// calls is a stored record of calls, each given as "server tool outcome".
func calls(t *testing.T, list ...string) string {
	t.Helper()
	rec := queue.ToolCallRecord{Calls: []queue.ToolEntry{}}
	for _, l := range list {
		f := strings.Fields(l)
		rec.Calls = append(rec.Calls, queue.ToolEntry{Server: f[0], Tool: f[1], Outcome: f[2]})
	}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// finishedRun is a run of agent that ended now (the store stamps finished_at itself), with calls.
func finishedRun(t *testing.T, st *store.Store, id, agent, entries string, shadow bool) {
	t.Helper()
	j := &store.Job{RunID: id, AgentKey: agent, State: store.StateRunning, Shadow: shadow, CreatedAt: time.Now().UTC()}
	if err := st.CreateJob(j); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateToolCalls(id, 1, 0, entries); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateState(id, store.StateRunning, store.StateDone); err != nil {
		t.Fatal(err)
	}
}

func reopenable(t *testing.T, path string) *store.Store {
	t.Helper()
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func scrape(t *testing.T, tr *toolRuns) string {
	t.Helper()
	var b bytes.Buffer
	m := metrics.NewWriter(&b)
	tr.write(m)
	if err := m.Err(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// samples are the output's sample lines, without the metric prefix.
func samples(out string) string {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, strings.TrimPrefix(l, metrics.Prefix))
		}
	}
	return strings.Join(lines, "\n")
}

func wantSample(t *testing.T, out, family, agent, tool string, n int) {
	t.Helper()
	line := fmt.Sprintf("%s{agent=%q,server=\"docs\",tool=%q} %d\n", metrics.Name(family), agent, tool, n)
	if !strings.Contains(out, line) {
		t.Errorf("missing %q in:\n%s", line, out)
	}
}

func TestToolRuns_CountsRunsNotCalls(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orch.db")
	st := reopenable(t, path)
	finishedRun(t, st, "r1", "alpha", calls(t, "docs md_section error", "docs md_section ok", "docs search ok", "docs search ok"), false)
	finishedRun(t, st, "r2", "alpha", calls(t, "docs md_section error", "docs md_section error"), true)
	finishedRun(t, st, "r3", "alpha", calls(t, "docs md_section refused"), false)
	finishedRun(t, st, "r4", "beta", calls(t, "docs md_section ok"), false)
	finishedRun(t, st, "r5", "beta", "not json", false)
	// not finished: not counted
	if err := st.CreateJob(&store.Job{RunID: "r6", AgentKey: "beta", State: store.StateRunning, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateToolCalls("r6", 1, 0, calls(t, "docs md_section error")); err != nil {
		t.Fatal(err)
	}
	// a memory pass: not the agent's own run
	pass := &store.Job{RunID: "r7", AgentKey: "beta", Purpose: "consolidate", State: store.StateRunning, CreatedAt: time.Now().UTC()}
	if err := st.CreateJob(pass); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateToolCalls("r7", 1, 0, calls(t, "docs md_section error")); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateState("r7", store.StateRunning, store.StateDone); err != nil {
		t.Fatal(err)
	}

	first := scrape(t, &toolRuns{read: st.EachFinishedToolRun, now: time.Now, logf: t.Logf})
	wantSample(t, first, "agent_tool_runs", "alpha", "md_section", 3)
	wantSample(t, first, "agent_tool_runs_with_error", "alpha", "md_section", 3)
	// r1 corrected its call and went on; r2 and r3 never got an answer
	wantSample(t, first, "agent_tool_runs_without_success", "alpha", "md_section", 2)
	wantSample(t, first, "agent_tool_runs", "alpha", "search", 1)
	wantSample(t, first, "agent_tool_runs_with_error", "alpha", "search", 0)
	wantSample(t, first, "agent_tool_runs_without_success", "alpha", "search", 0)
	wantSample(t, first, "agent_tool_runs", "beta", "md_section", 1)
	wantSample(t, first, "agent_tool_runs_with_error", "beta", "md_section", 0)
	if !strings.Contains(first, metrics.Name("agent_tool_runs_read_ok")+" 1\n") || !strings.Contains(first, metrics.Name("agent_tool_runs_left_out")+" 0\n") {
		t.Errorf("read_ok or left_out:\n%s", first)
	}

	// a new process on the same store gives the same numbers
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	again := reopenable(t, path)
	if got := scrape(t, &toolRuns{read: again.EachFinishedToolRun, now: time.Now, logf: t.Logf}); got != first {
		t.Errorf("after a restart:\n%s\nbefore:\n%s", got, first)
	}
}

func TestToolRuns_LeavesOutRunsOlderThan72Hours(t *testing.T) {
	st := reopenable(t, filepath.Join(t.TempDir(), "orch.db"))
	finishedRun(t, st, "r1", "alpha", calls(t, "docs search error"), false)
	at := func(d time.Duration) string {
		return scrape(t, &toolRuns{read: st.EachFinishedToolRun, now: func() time.Time { return time.Now().Add(d) }, logf: t.Logf})
	}
	wantSample(t, at(71*time.Hour), "agent_tool_runs", "alpha", "search", 1)
	if out := at(73 * time.Hour); strings.Contains(out, `agent="alpha"`) {
		t.Errorf("a run older than 72 h is counted:\n%s", out)
	}
}

func TestToolRuns_ReadsAtMostEveryFiveMinutes(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	reads := 0
	tr := &toolRuns{now: func() time.Time { return now }, logf: t.Logf,
		read: func(since time.Time, limit int, each func(string, string)) error {
			reads++
			if !since.Equal(now.Add(-72*time.Hour)) || limit != 5000 {
				t.Errorf("read since %v, limit %d", since, limit)
			}
			each("alpha", calls(t, "docs search ok"))
			return nil
		}}
	first := scrape(t, tr)
	now = now.Add(5*time.Minute - time.Second)
	if got := scrape(t, tr); reads != 1 || got != first {
		t.Errorf("within 5 minutes: %d reads\n%s", reads, got)
	}
	now = now.Add(time.Second)
	scrape(t, tr)
	if reads != 2 {
		t.Errorf("after 5 minutes: %d reads", reads)
	}
}

func TestToolRuns_FailingRead(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	var fail error
	var logged []string
	tr := &toolRuns{now: func() time.Time { return now },
		logf: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) },
		read: func(_ time.Time, _ int, each func(string, string)) error {
			each("alpha", calls(t, "docs search ok")) // part of an answer is no answer
			return fail
		}}
	next := func() string {
		now = now.Add(5 * time.Minute)
		return samples(scrape(t, tr))
	}
	next()
	fail = errors.New("disk gone")
	for range 3 {
		if got := next(); got != "agent_tool_runs_read_ok 0" {
			t.Errorf("failing read: %q", got)
		}
	}
	if len(logged) != 1 {
		t.Errorf("one error, logged %d times: %q", len(logged), logged)
	}
	fail = errors.New("disk locked")
	next()
	fail = nil
	if got := next(); !strings.Contains(got, "agent_tool_runs_read_ok 1") || !strings.Contains(got, `agent="alpha"`) {
		t.Errorf("recovered: %q", got)
	}
	fail = errors.New("disk locked")
	next()
	if len(logged) != 3 {
		t.Errorf("logged once per change: %q", logged)
	}

	// a closed store is such a read
	st := reopenable(t, filepath.Join(t.TempDir(), "orch.db"))
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if got := samples(scrape(t, &toolRuns{read: st.EachFinishedToolRun, now: time.Now, logf: t.Logf})); got != "agent_tool_runs_read_ok 0" {
		t.Errorf("closed store: %q", got)
	}
}

func TestToolRuns_CutsTheLabelSets(t *testing.T) {
	tr := &toolRuns{now: time.Now, logf: t.Logf,
		read: func(_ time.Time, _ int, each func(string, string)) error {
			for i := range toolRunsMaxSets + 1 {
				each("alpha", calls(t, fmt.Sprintf("docs tool%04d ok", i)))
			}
			// the last by name, kept because it has an error; one more set than the bound twice
			each("zeta", calls(t, "docs broken error"))
			return nil
		}}
	out := scrape(t, tr)
	wantSample(t, out, "agent_tool_runs_with_error", "zeta", "broken", 1)
	if n := strings.Count(out, "\n"+metrics.Name("agent_tool_runs")+"{"); n != toolRunsMaxSets {
		t.Errorf("%d label sets", n)
	}
	if n := strings.Count(out, "\n"+metrics.Name("agent_tool_runs_with_error")+"{"); n != toolRunsMaxSets {
		t.Errorf("%d label sets with errors", n)
	}
	if !strings.Contains(out, metrics.Name("agent_tool_runs_left_out")+" 2\n") {
		t.Error("left_out is not 2")
	}
}

func TestToolRuns_WritesTheLargestPromptPerAgent(t *testing.T) {
	var fail error
	now := time.Now()
	tr := &toolRuns{now: func() time.Time { return now }, logf: t.Logf,
		read: func(time.Time, int, func(agent, entries string)) error { return nil },
		prompts: func(time.Time, int) (map[string]int, error) {
			return map[string]int{"beta": 61000, "alpha": 98000}, fail
		}}
	want := "agent_tool_runs_read_ok 1\nagent_tool_runs_left_out 0\nagent_prompt_tokens_max{agent=\"alpha\"} 98000\nagent_prompt_tokens_max{agent=\"beta\"} 61000"
	if got := samples(scrape(t, tr)); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	fail, now = errors.New("disk gone"), now.Add(toolRunsEvery)
	if got := samples(scrape(t, tr)); got != "agent_tool_runs_read_ok 0" {
		t.Errorf("after a failed read:\n%s", got)
	}
}

func TestToolRuns_CountsTheRejectedRunsPerAgent(t *testing.T) {
	var fail error
	now := time.Now()
	tr := &toolRuns{now: func() time.Time { return now }, logf: t.Logf,
		read: func(time.Time, int, func(agent, entries string)) error { return nil },
		acceptances: func(since time.Time, limit int, each func(agent, record string)) error {
			if !since.Equal(now.Add(-72*time.Hour)) || limit != 5000 {
				t.Errorf("read since %v, limit %d", since, limit)
			}
			each("beta", `{"state":"accepted","mode":"enforce","verdict":"none","checks_failed":[]}`)
			for _, state := range []string{"rejected", "accepted", "unchecked", "rejected"} {
				each("alpha", `{"state":"`+state+`","mode":"shadow","verdict":"none","checks_failed":[]}`)
			}
			each("gamma", "not a record")
			return fail
		}}
	want := "agent_tool_runs_read_ok 1\nagent_tool_runs_left_out 0\n" +
		"agent_runs_checked{agent=\"alpha\"} 3\nagent_runs_checked{agent=\"beta\"} 1\n" +
		"agent_runs_rejected{agent=\"alpha\"} 2\nagent_runs_rejected{agent=\"beta\"} 0"
	if got := samples(scrape(t, tr)); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	fail, now = errors.New("disk gone"), now.Add(toolRunsEvery)
	if got := samples(scrape(t, tr)); got != "agent_tool_runs_read_ok 0" {
		t.Errorf("after a failed read:\n%s", got)
	}
}
