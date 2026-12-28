// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/backends"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner/runnertest"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

var (
	toolFrom = time.Date(2026, 12, 1, 10, 0, 0, 500e6, time.UTC)
	toolTo   = toolFrom.Add(time.Minute)
)

func toolEntry(change map[string]any) map[string]any {
	e := map[string]any{"span_id": "00f067aa0ba902b7", "server": "notes", "tool": "notes_query",
		"start": "2026-12-01T10:00:00Z", "duration_ms": 5.0, "outcome": "ok"}
	for k, v := range change {
		e[k] = v
	}
	return e
}

func checkTools(entries ...any) ToolCallRecord {
	return toolCalls("run-1", map[string]any{runner.UsageToolEntries: entries}, map[string][]string{"notes": {"notes.search", "list-all"}}, []string{"notes_query", "notes.put", "other.secret_tool"}, toolFrom, toolTo)
}

func TestToolCallsKeepsCheckedEntries(t *testing.T) {
	got := checkTools(toolEntry(nil), toolEntry(map[string]any{"span_id": "00f067aa0ba902b8", "tool": "put", "outcome": "refused"}))
	if got.Reported != 2 || len(got.Calls) != 2 || got.Refused != 0 || got.Unknown != 0 || got.Calls[0].Tool != "notes_query" ||
		got.Calls[0].Server != "notes" || got.Calls[1].Tool != "put" {
		t.Fatalf("%+v", got)
	}
}

func TestToolCallsRefusesABadEntry(t *testing.T) {
	for name, change := range map[string]map[string]any{
		"no id": {"span_id": ""}, "short id": {"span_id": "00f067"}, "upper id": {"span_id": "00F067AA0BA902B7"},
		"zero id": {"span_id": "0000000000000000"}, "no time": {"start": "yesterday"},
		"before the run": {"start": "2026-12-01T09:59:59Z"}, "after the run": {"start": "2026-12-01T10:05:00Z"},
		"past the run's end": {"start": "2026-12-01T10:00:50Z", "duration_ms": 20000.0}, "negative": {"duration_ms": -1.0}, "fraction": {"duration_ms": 1.5}, "longer than the run": {"duration_ms": 1e9},
		"text duration": {"duration_ms": "5"}, "outcome": {"outcome": "the answer is 42"},
	} {
		if got := checkTools(toolEntry(change)); len(got.Calls) != 0 || got.Refused != 1 || got.Reported != 1 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := checkTools(toolEntry(nil), toolEntry(nil)); len(got.Calls) != 1 || got.Refused != 1 {
		t.Errorf("a repeated span id: %+v", got)
	}
	if got := checkTools("text", nil, 3.0); got.Refused != 3 || len(got.Calls) != 0 {
		t.Errorf("no objects: %+v", got)
	}
}

// The catalog's list names a tool without the profile's, under the runtime's form of it too.
func TestToolCallsNamesByTheCatalogsList(t *testing.T) {
	for reported, want := range map[string]string{
		"notes.search": "notes.search", "notes_search": "notes.search", "list_all": "list-all", "put": "put",
		"search": UnknownTool, "notes-search": UnknownTool,
	} {
		if got := checkTools(toolEntry(map[string]any{"tool": reported})); got.Calls[0].Tool != want {
			t.Errorf("%s = %s, want %s", reported, got.Calls[0].Tool, want)
		}
	}
	// a call that ends with the run is kept
	if got := checkTools(toolEntry(map[string]any{"start": "2026-12-01T10:00:59Z", "duration_ms": 1500.0})); len(got.Calls) != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestToolCallsNamesWhatTheRunWasNotGiven(t *testing.T) {
	for name, c := range map[string]struct {
		change       map[string]any
		server, tool string
	}{
		"another server":   {map[string]any{"server": "mail"}, UnknownTool, UnknownTool},
		"a server of text": {map[string]any{"server": "/etc/passwd"}, UnknownTool, UnknownTool},
		"an unlisted tool": {map[string]any{"tool": "c2VjcmV0LXZhbHVl"}, "notes", UnknownTool},
		"a path as a name": {map[string]any{"tool": "/home/x/key"}, "notes", UnknownTool},
		"no name":          {map[string]any{"tool": 7.0}, "notes", UnknownTool},
	} {
		got := checkTools(toolEntry(c.change))
		if len(got.Calls) != 1 || got.Calls[0].Server != c.server || got.Calls[0].Tool != c.tool || got.Unknown != 1 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// a profile that lists no tool names none
	got := toolCalls("run-1", map[string]any{runner.UsageToolEntries: []any{toolEntry(nil)}}, map[string][]string{"notes": nil}, nil, toolFrom, toolTo)
	if got.Calls[0].Tool != UnknownTool || got.Calls[0].Server != "notes" {
		t.Fatalf("%+v", got)
	}
	// an extra field of an entry goes nowhere
	data, err := json.Marshal(checkTools(toolEntry(map[string]any{"arguments": "secret text"})))
	if err != nil || strings.Contains(string(data), "secret text") {
		t.Fatalf("%s %v", data, err)
	}
}

func TestToolCallsBoundsTenThousandCalls(t *testing.T) {
	var list []any
	for i := range 10000 {
		list = append(list, toolEntry(map[string]any{"span_id": fmt.Sprintf("%016x", i+1)}))
	}
	got := checkTools(list...)
	if len(got.Calls) != runner.MaxToolEntries || got.LeftOut != 10000-runner.MaxToolEntries || got.Reported != 10000 {
		t.Fatalf("kept %d, left out %d, reported %d", len(got.Calls), got.LeftOut, got.Reported)
	}
	if data, err := json.Marshal(got); err != nil || len(data) > 64<<10 {
		t.Fatalf("%d bytes, %v", len(data), err)
	}
}

func TestSumRunUsageJoinsTheSessionsToolEntries(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, n, leftOut int) {
		list := []any{}
		for i := range n {
			list = append(list, toolEntry(map[string]any{"span_id": fmt.Sprintf("%s-%d", name, i)}))
		}
		data, err := json.Marshal(map[string]any{runner.UsageToolEntries: list, runner.UsageToolEntriesLeftOut: leftOut})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("r.json", 150, 3)
	write("r.a2.json", 100, 4)
	sum, ok := sumRunUsage(dir, "r", map[string]any{runner.UsageToolEntries: []any{}})
	list, _ := sum[runner.UsageToolEntries].([]any)
	if !ok || len(list) != runner.MaxToolEntries || sum[runner.UsageToolEntriesLeftOut] != 57.0 {
		t.Fatalf("%d entries, left out %v", len(list), sum[runner.UsageToolEntriesLeftOut])
	}
}

// Past the session files a sum reads, the last session's entries stay and the record says that
// more were left out than it counts.
func TestSumRunUsageSaysWhenTheCountIsALowerBound(t *testing.T) {
	dir := t.TempDir()
	for i := range maxUsageSessions + 1 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("r.a%d.json", i+2)), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sum, ok := sumRunUsage(dir, "r", map[string]any{runner.UsageToolEntries: []any{toolEntry(nil)}})
	got := toolCalls("run-1", sum, map[string][]string{"notes": nil}, nil, toolFrom, toolTo)
	if !ok || !got.LowerBound || got.Reported != 1 {
		t.Fatalf("%v %+v", ok, got)
	}
}

// FuzzToolCalls: whatever a report holds, what is kept is bounded, inside the run's window, and
// names only what the run was given.
func FuzzToolCalls(f *testing.F) {
	for _, seed := range []string{
		`{}`, `{"tool_entries":[{}],"tool_entries_left_out":-4}`,
		`{"tool_entries":[{"span_id":"00f067aa0ba902b7","server":"notes","tool":"notes_query","start":"2026-12-01T10:00:30Z","duration_ms":5,"outcome":"ok"}]}`,
		`{"tool_entries":[{"span_id":"00f067aa0ba902b7","server":"x","tool":"../../etc","start":"2026-12-01T12:00:30+02:00","duration_ms":0,"outcome":"error"}],"tool_entries_left_out":1e300}`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		var usage map[string]any
		if json.Unmarshal([]byte(raw), &usage) != nil {
			return
		}
		got := toolCalls("run-1", usage, map[string][]string{"notes": {"a.b"}}, []string{"notes_query"}, toolFrom, toolTo)
		if len(got.Calls) > runner.MaxToolEntries || got.LeftOut < 0 || got.Reported != len(got.Calls)+got.Refused+got.LeftOut {
			t.Fatalf("%+v", got)
		}
		for _, c := range got.Calls {
			at, err := time.Parse(time.RFC3339Nano, c.Start)
			if err != nil || at.Before(toolFrom.Truncate(time.Second)) || at.Add(time.Duration(c.DurationMS)*time.Millisecond).After(toolTo) || c.DurationMS < 0 || !isSpanID(c.SpanID) ||
				!slices.Contains([]string{"notes", UnknownTool}, c.Server) || !slices.Contains([]string{"notes_query", "a.b", UnknownTool}, c.Tool) ||
				!slices.Contains([]string{"ok", "error", "refused"}, c.Outcome) {
				t.Fatalf("%+v", c)
			}
		}
	})
}

// A finished run keeps its runner's entries. This profile has no grants, so the controller knows
// no server of it and names none.
func TestARunKeepsItsToolCalls(t *testing.T) {
	step := func(_ context.Context, _ runner.Session) (*runner.Result, error) {
		entry := toolEntry(map[string]any{"start": time.Now().UTC().Format(time.RFC3339)})
		return &runner.Result{Response: "done", Usage: map[string]any{runner.UsageToolEntries: []any{entry}, runner.UsageToolEntriesLeftOut: 2.0}}, nil
	}
	r := newRig(t, rigOptions{runner: runnertest.New(step)})
	r.submit("run-1", defaultProfile)
	r.tick()
	if j := r.job("run-1"); j.State != store.StateDone || j.ToolCalls != 3 {
		t.Fatalf("job = %s, %d tool calls", j.State, j.ToolCalls)
	}
	stored, err := r.st.ToolEntries("run-1")
	var rec ToolCallRecord
	if err != nil || json.Unmarshal([]byte(stored), &rec) != nil || len(rec.Calls) != 1 || rec.Calls[0].Server != UnknownTool ||
		rec.Calls[0].Tool != UnknownTool || rec.LeftOut != 2 {
		t.Fatalf("stored %q, %v", stored, err)
	}
}

// The reported id is never kept: 16 hex digits can spell a word. Nor is a fraction of a second.
func TestToolCallsKeepNoReportedIDAndNoFraction(t *testing.T) {
	got := checkTools(toolEntry(map[string]any{"span_id": "70617373776f7264", "start": "2026-12-01T10:00:30.123456789Z"}))
	data, err := json.Marshal(got)
	if err != nil || len(got.Calls) != 1 || strings.Contains(string(data), "70617373776f7264") || strings.Contains(string(data), "123456") {
		t.Fatalf("%s %v", data, err)
	}
	if !isSpanID(got.Calls[0].SpanID) || got.Calls[0].SpanID != toolSpanID("run-1", "70617373776f7264") ||
		got.Calls[0].SpanID == toolSpanID("run-2", "70617373776f7264") {
		t.Fatalf("%+v", got.Calls[0])
	}
}

func TestToolNamesThatMeetOrBelongElsewhere(t *testing.T) {
	name := func(reported string, listed, allowed []string) string {
		return toolName("notes", reported, listed, allowed)
	}
	both := []string{"get-all", "get.all"}
	for reported, want := range map[string]string{"get_all": UnknownTool, "get-all": "get-all", "get.all": "get.all"} {
		if got := name(reported, both, nil); got != want {
			t.Errorf("%s = %s, want %s", reported, got, want)
		}
	}
	if got := name("get_all", []string{"get_all", "get-all"}, nil); got != UnknownTool {
		t.Errorf("a name and another's runtime form: %s", got)
	}
	for _, reported := range []string{"other.secret_tool", "other_secret_tool", "secret_tool"} {
		if got := name(reported, nil, []string{"other.secret_tool"}); got != UnknownTool {
			t.Errorf("another server's %s = %s", reported, got)
		}
	}
	for _, bad := range []string{"_hidden", ".hidden", "1st", strings.Repeat("x", 65)} {
		if got := name(bad, []string{bad}, []string{bad}); got != UnknownTool {
			t.Errorf("%s = %s", bad, got)
		}
	}
}

func TestToolCallsClampAHugeCount(t *testing.T) {
	for _, n := range []float64{1e300, 1 << 60, 3e9} {
		got := toolCalls("run-1", map[string]any{runner.UsageToolEntriesLeftOut: n}, nil, nil, toolFrom, toolTo)
		if got.Reported != math.MaxInt32 || !got.LowerBound {
			t.Errorf("%g: %+v", n, got)
		}
	}
	dir := t.TempDir()
	for name, body := range map[string]string{"r.json": `{"tool_entries":[],"tool_entries_left_out":1e300}`, "r.a2.json": `{}`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sum, _ := sumRunUsage(dir, "r", nil)
	if sum[runner.UsageToolEntriesLowerBound] != true {
		t.Fatalf("%v", sum)
	}
}

// A run a drain requeued between attempts keeps the first attempt's calls though it is cancelled
// while it waits; run again, the record holds both, with and without usage files.
func TestToolCallsOfARequeuedDispatchAreKept(t *testing.T) {
	for _, dir := range []string{"", t.TempDir()} {
		var policy *backends.Policy
		var n atomic.Int32
		run := runnertest.New(func(_ context.Context, s runner.Session) (*runner.Result, error) {
			i := n.Add(1)
			entry := toolEntry(map[string]any{"span_id": fmt.Sprintf("%016x", i), "start": time.Now().UTC().Format(time.RFC3339)})
			usage := map[string]any{runner.UsageToolEntries: []any{entry}}
			if s.UsagePath != "" {
				data, err := json.Marshal(usage)
				if err == nil {
					err = os.WriteFile(s.UsagePath, data, 0o600)
				}
				if err != nil {
					return nil, err
				}
			}
			if i == 1 {
				if _, err := policy.SetDrained("engine-a", true); err != nil {
					return nil, err
				}
				return &runner.Result{Usage: usage}, runner.Wrap(runner.TurnFailed, errors.New("first attempt"))
			}
			return &runner.Result{Response: "second", Usage: usage}, nil
		})
		r := newRig(t, rigOptions{runner: run, profiles: profileWith("max_attempts: 3\n"),
			tweak: func(c *Config) { c.UsageDir = dir }})
		policy = r.policy
		r.submit("run-1", defaultProfile)
		r.tick()
		if j := r.job("run-1"); j.State != store.StateQueued || j.ToolCalls != 1 {
			t.Fatalf("usage files %t: %s with %d calls", dir != "", j.State, j.ToolCalls)
		}
		if _, err := policy.SetDrained("engine-a", false); err != nil {
			t.Fatal(err)
		}
		r.tick()
		if j := r.job("run-1"); j.State != store.StateDone || j.ToolCalls != 2 {
			t.Fatalf("usage files %t: %s with %d calls", dir != "", j.State, j.ToolCalls)
		}
	}
}
