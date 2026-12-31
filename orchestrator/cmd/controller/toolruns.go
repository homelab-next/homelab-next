// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/accept"
	"github.com/homelab-next/homelab-next/orchestrator/internal/metrics"
	"github.com/homelab-next/homelab-next/orchestrator/internal/queue"
)

// The bounds of the tool run gauges: how far back they look, how many of the newest jobs one read
// covers, how long its answer serves the scrapes, and how many label sets are written.
const (
	toolRunsWindow  = 72 * time.Hour
	toolRunsMaxJobs = 5000
	toolRunsEvery   = 5 * time.Minute
	toolRunsMaxSets = 2000
)

type toolKey struct{ agent, server, tool string }

type toolCount struct {
	toolKey
	runs, withError, noSuccess int
}

type checkedCount struct{ runs, rejected int }

// toolRuns answers, per agent and tool, how many finished runs called it, in how many a call of it
// did not end ok and in how many none did. It counts from the store, so a restart keeps the numbers.
type toolRuns struct {
	read func(since time.Time, limit int, each func(agent, entries string)) error
	// prompts gives each agent's largest prompt of one model call; nil: not written
	prompts func(since time.Time, limit int) (map[string]int, error)
	// acceptances gives each run's stored acceptance record; nil: not written
	acceptances func(since time.Time, limit int, each func(agent, record string)) error
	now         func() time.Time
	logf        func(format string, a ...any)

	mu      sync.Mutex
	at      time.Time // of the last read; zero before the first
	counts  []toolCount
	leftOut int
	largest map[string]int          // by agent
	checked map[string]checkedCount // by agent
	failed  string                  // the last read's error, "" when it worked
}

func (t *toolRuns) write(m *metrics.Writer) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now := t.now(); t.at.IsZero() || now.Sub(t.at) >= toolRunsEvery {
		t.at = now
		t.refresh(now)
	}
	m.Family(metrics.Name("agent_tool_runs_read_ok"), "gauge", "Whether the last read of the runs' tool calls, prompt sizes and acceptance records from the store worked (1) or not (0); at 0 the agent_tool_runs, agent_prompt_tokens_max and agent_runs_checked gauges are not written.")
	m.Sample(metrics.Name("agent_tool_runs_read_ok"), metrics.Bool(t.failed == ""))
	if t.failed != "" {
		return
	}
	labels := func(c toolCount) []metrics.Label {
		return []metrics.Label{{Name: "agent", Value: c.agent}, {Name: "server", Value: c.server}, {Name: "tool", Value: c.tool}}
	}
	m.Family(metrics.Name("agent_tool_runs"), "gauge", "The agent's finished runs of the last 72 hours (among the newest 5000 jobs of all agents) that called the tool at least once. Shadow runs count, memory passes do not. Read from the store at most every 5 minutes.")
	for _, c := range t.counts {
		m.Sample(metrics.Name("agent_tool_runs"), float64(c.runs), labels(c)...)
	}
	m.Family(metrics.Name("agent_tool_runs_with_error"), "gauge", "Of agent_tool_runs, the runs in which at least one call of the tool ended other than ok.")
	for _, c := range t.counts {
		m.Sample(metrics.Name("agent_tool_runs_with_error"), float64(c.withError), labels(c)...)
	}
	m.Family(metrics.Name("agent_tool_runs_without_success"), "gauge", "Of agent_tool_runs, the runs in which no call of the tool ended ok: the run went on without what it asked for. A call that was refused, corrected and sent again counts only in agent_tool_runs_with_error.")
	for _, c := range t.counts {
		m.Sample(metrics.Name("agent_tool_runs_without_success"), float64(c.noSuccess), labels(c)...)
	}
	m.Family(metrics.Name("agent_tool_runs_left_out"), "gauge", "Label sets of agent_tool_runs not written because there were more than 2000; those with the fewest errors are left out.")
	m.Sample(metrics.Name("agent_tool_runs_left_out"), float64(t.leftOut))
	m.Family(metrics.Name("agent_prompt_tokens_max"), "gauge", "The largest prompt of one model call, cached input included, in the agent's finished runs of the last 72 hours (among the newest 5000 jobs of all agents). A run in which a call reported no size is left out.")
	for _, agent := range slices.Sorted(maps.Keys(t.largest)) {
		m.Sample(metrics.Name("agent_prompt_tokens_max"), float64(t.largest[agent]), metrics.Label{Name: "agent", Value: agent})
	}
	agents := slices.Sorted(maps.Keys(t.checked))
	m.Family(metrics.Name("agent_runs_checked"), "gauge", "The agent's finished runs of the last 72 hours (among the newest 5000 jobs of all agents) that its acceptance contract accepted or rejected, in either mode. A run whose checks could not all be measured is left out.")
	for _, agent := range agents {
		m.Sample(metrics.Name("agent_runs_checked"), float64(t.checked[agent].runs), metrics.Label{Name: "agent", Value: agent})
	}
	m.Family(metrics.Name("agent_runs_rejected"), "gauge", "Of agent_runs_checked, the runs the contract rejected. In shadow mode a rejected run still ends done, so nothing else shows it.")
	for _, agent := range agents {
		m.Sample(metrics.Name("agent_runs_rejected"), float64(t.checked[agent].rejected), metrics.Label{Name: "agent", Value: agent})
	}
}

// refresh reads the store and replaces the counts. A run whose entries were partly left out or
// refused counts with what is there.
func (t *toolRuns) refresh(now time.Time) {
	sets := map[toolKey]*toolCount{}
	err := t.read(now.Add(-toolRunsWindow), toolRunsMaxJobs, func(agent, entries string) {
		var rec queue.ToolCallRecord
		if json.Unmarshal([]byte(entries), &rec) != nil {
			return
		}
		type outcomes struct{ bad, good bool } // of this run's calls of one tool: one did not end ok, one did
		used := map[toolKey]outcomes{}
		for _, c := range rec.Calls {
			k := toolKey{agent, c.Server, c.Tool}
			o := used[k]
			o.bad, o.good = o.bad || c.Outcome != "ok", o.good || c.Outcome == "ok"
			used[k] = o
		}
		for k, o := range used {
			n := sets[k]
			if n == nil {
				n = &toolCount{toolKey: k}
				sets[k] = n
			}
			n.runs++
			if o.bad {
				n.withError++
			}
			if !o.good {
				n.noSuccess++
			}
		}
	})
	var largest map[string]int
	if err == nil && t.prompts != nil {
		largest, err = t.prompts(now.Add(-toolRunsWindow), toolRunsMaxJobs)
	}
	checked := map[string]checkedCount{}
	if err == nil && t.acceptances != nil {
		err = t.acceptances(now.Add(-toolRunsWindow), toolRunsMaxJobs, func(agent, record string) {
			rec, ok := accept.DecodeRecord(record)
			if !ok || rec.State != accept.StateAccepted && rec.State != accept.StateRejected {
				return
			}
			n := checked[agent]
			n.runs++
			if rec.State == accept.StateRejected {
				n.rejected++
			}
			checked[agent] = n
		})
	}
	if err != nil {
		if err.Error() != t.failed {
			t.logf("controller: metrics: cannot read the runs' records: %v", err)
		}
		t.failed, t.counts, t.leftOut, t.largest, t.checked = err.Error(), nil, 0, nil, nil
		return
	}
	counts := make([]toolCount, 0, len(sets))
	for _, n := range sets {
		counts = append(counts, *n)
	}
	slices.SortFunc(counts, func(a, b toolCount) int {
		return cmp.Or(cmp.Compare(b.withError, a.withError), cmp.Compare(b.runs, a.runs),
			cmp.Compare(a.agent, b.agent), cmp.Compare(a.server, b.server), cmp.Compare(a.tool, b.tool))
	})
	t.failed, t.leftOut = "", max(0, len(counts)-toolRunsMaxSets)
	t.counts, t.largest, t.checked = counts[:len(counts)-t.leftOut], largest, checked
}
