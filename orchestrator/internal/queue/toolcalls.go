// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/backends"
	"github.com/homelab-next/homelab-next/orchestrator/internal/grants"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// The tool calls of a run (ADR-0047 decision 3). The entries come from a stream the agent itself
// can write, so each is held to what the controller knows of the run, and nothing but checked
// names and numbers is kept: no argument, result, path or text, also not inside a name.

// UnknownTool stands for a server the run was not given, and for a tool that neither the server's
// catalog list nor the profile's allowed_tools names.
const UnknownTool = "unknown"

// ToolEntry is one kept entry. SpanID is derived from the run and the reported id, which is never
// kept: 16 hex digits can spell text.
type ToolEntry struct {
	SpanID     string `json:"span_id"`
	Server     string `json:"server"`
	Tool       string `json:"tool"`
	Start      string `json:"start"`
	DurationMS int64  `json:"duration_ms"`
	Outcome    string `json:"outcome"`
}

// ToolCallRecord is what a run keeps of its tool calls. Reported is the entries kept, refused
// (a bad id, time, duration or outcome) and left out (past runner.MaxToolEntries) together;
// Unknown is the kept ones with a name replaced by UnknownTool. LowerBound says that more calls
// were left out than LeftOut and Reported count.
type ToolCallRecord struct {
	Reported int         `json:"reported"`
	Calls    []ToolEntry `json:"calls"`
	LeftOut  int         `json:"left_out"`
	Refused  int         `json:"refused"`
	Unknown  int         `json:"unknown"`

	LowerBound bool `json:"lower_bound"`
}

// leftOut is a report's count of entries left out, cut to a count a reader can add to, and
// whether more were left out than it.
func leftOut(usage map[string]any) (float64, bool) {
	lower, _ := usage[runner.UsageToolEntriesLowerBound].(bool)
	f, ok := usage[runner.UsageToolEntriesLeftOut].(float64)
	switch {
	case !ok || math.IsNaN(f) || f < 0:
		return 0, lower
	case f > math.MaxInt32:
		return math.MaxInt32, true
	}
	return math.Trunc(f), lower
}

// toolSpanID is the id a kept entry has, for the one the run's stream gave it.
func toolSpanID(runID, reported string) string {
	sum := sha256.Sum256([]byte(runID + "\x00" + reported))
	return hex.EncodeToString(sum[:8])
}

// toolCalls checks a usage report's entries for run runID, which was given servers (each name with its
// catalog tools), under a profile that lists allowed (a tool's name, or server.tool), and that
// ran from from to to.
func toolCalls(runID string, usage map[string]any, servers map[string][]string, allowed []string, from, to time.Time) ToolCallRecord {
	list, _ := usage[runner.UsageToolEntries].([]any)
	out := ToolCallRecord{Calls: []ToolEntry{}}
	n, lower := leftOut(usage)
	out.LeftOut, out.LowerBound = int(n), lower
	if len(list) > runner.MaxToolEntries {
		out.LeftOut += len(list) - runner.MaxToolEntries
		list = list[:runner.MaxToolEntries]
	}
	// a runtime gives a start in whole seconds, cut down
	from = from.Truncate(time.Second)
	seen := map[string]bool{}
	for _, v := range list {
		m, _ := v.(map[string]any)
		id, _ := m["span_id"].(string)
		at, _ := m["start"].(string)
		start, err := time.Parse(time.RFC3339, at)
		took, isNum := m["duration_ms"].(float64)
		outcome, _ := m["outcome"].(string)
		if !isSpanID(id) || seen[id] || err != nil || start.Before(from) || start.After(to) ||
			!isNum || took != math.Trunc(took) || took < 0 || took > float64(to.Sub(from).Milliseconds()) ||
			start.Add(time.Duration(took)*time.Millisecond).After(to) ||
			(outcome != "ok" && outcome != "error" && outcome != "refused") {
			out.Refused++
			continue
		}
		seen[id] = true
		server, _ := m["server"].(string)
		tool, _ := m["tool"].(string)
		listed, given := servers[server]
		if !given || !isSlug(server, 64) {
			server, tool = UnknownTool, UnknownTool
		} else {
			tool = toolName(server, tool, listed, allowed)
		}
		if tool == UnknownTool {
			out.Unknown++
		}
		// whole seconds, as a runtime gives them: a fraction would be free for the stream's writer
		out.Calls = append(out.Calls, ToolEntry{SpanID: toolSpanID(runID, id), Server: server, Tool: tool,
			Start: formatTime(start.Truncate(time.Second)), DurationMS: int64(took), Outcome: outcome})
	}
	out.Reported = len(out.Calls) + out.Refused + out.LeftOut
	return out
}

// toolName is the listed name a reported tool of server has, else UnknownTool. A runtime may
// report a name with each character outside [A-Za-z0-9_] as "_"; the listed name is what is kept,
// and a report two listed names would give names neither. An allowed entry with a "." is
// server.tool, and names a tool of that server alone.
func toolName(server, reported string, listed, allowed []string) string {
	names := slices.Clone(listed)
	for _, a := range allowed {
		if on, tool, dotted := strings.Cut(a, "."); !dotted {
			names = append(names, a)
		} else if on == server {
			names = append(names, tool)
		}
	}
	found := UnknownTool
	for _, n := range names {
		if !grants.IsToolName(n) || (n != reported && runtimeForm(n) != reported) {
			continue
		}
		if found != UnknownTool && found != n {
			return UnknownTool
		}
		found = n
	}
	return found
}

func runtimeForm(name string) string {
	return strings.NewReplacer(".", "_", "-", "_").Replace(name)
}

// isSpanID is 16 lower-case hex digits, not all zero.
func isSpanID(s string) bool {
	if len(s) != 16 || s == "0000000000000000" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !(s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'f') {
			return false
		}
	}
	return true
}

// recordToolCalls keeps the run's checked tool calls, best effort like record. It is called for
// every dispatch whose sessions ran, a requeued one too.
func (sch *Scheduler) recordToolCalls(d *dispatch, res *backends.Result) {
	runID := d.job.RunID
	j, err := sch.cfg.Store.GetJob(runID)
	if err != nil || j.StartedAt == nil {
		return
	}
	var usage map[string]any
	if res != nil {
		usage = res.Usage
	}
	// with usage files the sum holds every session of the run, an earlier dispatch's too
	summed := false
	if sch.cfg.UsageDir != "" {
		var total map[string]any
		if total, summed = sumRunUsage(runUsageDir(sch.cfg.UsageDir, runID), runID, usage); summed {
			usage = total
		}
	}
	servers := make(map[string][]string, len(d.session.Servers))
	for id, sv := range d.session.Servers {
		servers[id] = sv.Tools
	}
	rec := toolCalls(runID, usage, servers, d.prof.AllowedTools, *j.StartedAt, time.Now())
	if rec.Reported == 0 && !rec.LowerBound {
		return
	}
	// without them this dispatch's report is all there is: an earlier one's record is added to
	if !summed {
		stored, err := sch.cfg.Store.ToolEntries(runID)
		var before ToolCallRecord
		if err != nil {
			sch.logf("queue: run=%s cannot read the recorded tool calls: %v", runID, err)
		} else if stored != "" && json.Unmarshal([]byte(stored), &before) == nil {
			rec = before.add(rec)
		}
	}
	data, err := json.Marshal(rec)
	if err == nil {
		err = sch.cfg.Store.UpdateToolCalls(runID, rec.Reported, rec.Refused, string(data))
	}
	if err != nil {
		sch.logf("queue: run=%s cannot record the tool calls: %v", runID, err)
	}
}

// add is r with a later dispatch's record after it, within the bound.
func (r ToolCallRecord) add(later ToolCallRecord) ToolCallRecord {
	keep := max(0, min(len(later.Calls), runner.MaxToolEntries-len(r.Calls)))
	r.Calls = append(r.Calls, later.Calls[:keep]...)
	for _, c := range later.Calls[keep:] {
		if c.Tool == UnknownTool {
			later.Unknown--
		}
	}
	r.LeftOut += later.LeftOut + len(later.Calls) - keep
	r.Refused += later.Refused
	r.Unknown += later.Unknown
	r.Reported += later.Reported
	r.LowerBound = r.LowerBound || later.LowerBound
	return r
}
