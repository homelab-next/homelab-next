// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"encoding/json"
	"slices"
	"sync"
	"time"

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
	runs, withError int
}

// toolRuns answers, per agent and tool, how many finished runs called it and in how many a call
// of it did not end ok. It counts from the store, so a restart keeps the numbers.
type toolRuns struct {
	read func(since time.Time, limit int, each func(agent, entries string)) error
	now  func() time.Time
	logf func(format string, a ...any)

	mu      sync.Mutex
	at      time.Time // of the last read; zero before the first
	counts  []toolCount
	leftOut int
	failed  string // the last read's error, "" when it worked
}

func (t *toolRuns) write(m *metrics.Writer) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now := t.now(); t.at.IsZero() || now.Sub(t.at) >= toolRunsEvery {
		t.at = now
		t.refresh(now)
	}
	m.Family(metrics.Name("agent_tool_runs_read_ok"), "gauge", "Whether the last read of the runs' tool calls from the store worked (1) or not (0); at 0 the agent_tool_runs gauges are not written.")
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
	m.Family(metrics.Name("agent_tool_runs_left_out"), "gauge", "Label sets of agent_tool_runs not written because there were more than 2000; those with the fewest errors are left out.")
	m.Sample(metrics.Name("agent_tool_runs_left_out"), float64(t.leftOut))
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
		bad := map[toolKey]bool{} // of this run's tools, whether a call did not end ok
		for _, c := range rec.Calls {
			k := toolKey{agent, c.Server, c.Tool}
			bad[k] = bad[k] || c.Outcome != "ok"
		}
		for k, failed := range bad {
			n := sets[k]
			if n == nil {
				n = &toolCount{toolKey: k}
				sets[k] = n
			}
			n.runs++
			if failed {
				n.withError++
			}
		}
	})
	if err != nil {
		if err.Error() != t.failed {
			t.logf("controller: metrics: cannot read the runs' tool calls: %v", err)
		}
		t.failed, t.counts, t.leftOut = err.Error(), nil, 0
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
	t.counts = counts[:len(counts)-t.leftOut]
}
