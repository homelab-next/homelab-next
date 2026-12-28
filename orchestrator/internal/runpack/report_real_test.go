// SPDX-License-Identifier: Apache-2.0

//go:build realhelper

package runpack

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The two real helpers joined through the controller's own halves: a pack, an answer with the
// run's mark, the report applied once and a second call that changes nothing; the same answer
// shape with another mark is no report. tests/agent/test_agent_run_report.py makes the helpers'
// files, runs this with the build tag realhelper and reads the memory; an ordinary run does not have it.
func TestRunReport_JoinsTheRealHelpers(t *testing.T) {
	raw := os.Getenv("HNX_RUNREPORT_HELPER")
	if raw == "" {
		t.Fatal("HNX_RUNREPORT_HELPER is not set: run from tests/agent/test_agent_run_report.py")
	}
	var h struct {
		Pack, Report []string
		Records      string
	}
	if err := json.Unmarshal([]byte(raw), &h); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	b := &Builder{RecordsDir: h.Records, RequestDir: t.TempDir(), Limit: 90 * time.Second,
		Launch: Command(h.Pack, h.Records, os.Environ()), Logf: t.Logf}
	launch, calls := ReportCommand(h.Report, h.Records, 30, os.Environ()), 0
	r := &Reporter{RecordsDir: h.Records, Dir: t.TempDir(), Limit: 90 * time.Second, Logf: t.Logf,
		Launch: func(ctx context.Context, runID, dir string) (int, error) {
			calls++
			return launch(ctx, runID, dir)
		}}
	// one run: its pack, and its request and answer with the given mark ("" = the run's own)
	run := func(id, mark, key string) (ReportRequest, string) {
		const task = "Look at the finding."
		pack, notice := b.Pack(ctx, Request{RunID: id, AgentKey: "reader", Lane: "real", TraceID: strings.Repeat("c", 32),
			Grants:   GrantSet{Toolsets: []string{"lake"}, Servers: []Server{{ID: "lake", Kind: "lake"}}},
			Dispatch: &Dispatch{Text: task, SHA256: Digest(task)}})
		if pack == nil {
			t.Fatalf("no pack: %s", notice)
		}
		data, err := os.ReadFile(filepath.Join(h.Records, id, "pack.json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Run struct {
				Mark string `json:"report_mark"`
			} `json:"run"`
		}
		if err := json.Unmarshal(data, &doc); err != nil || doc.Run.Mark == "" {
			t.Fatalf("no mark: %v", err)
		}
		if mark == "" {
			mark = doc.Run.Mark
		}
		answer := "I looked.\n<<<report " + mark + ">>>\n" +
			`{"status":"partial","summary":"looked","memory_updates":[{"scope":"analyst","op":"add","key":"` + key + `","value":"a stale exception"}]}` +
			"\n<<<end report " + mark + ">>>\n"
		return ReportRequest{RunID: id, State: "done", FinishedAt: time.Now().UTC().Format(time.RFC3339Nano),
			PackID: pack.ID, PromptSHA256: Digest(pack.Prompt)}, answer
	}
	right, answer := run(strings.Repeat("a", 32), "", "joined")
	for range 2 {
		if state, class, ok := r.Report(ctx, right, answer); !ok || state != ReportApplied || class != "" {
			t.Fatalf("report = %q %q %v", state, class, ok)
		}
	}
	if calls != 1 {
		t.Errorf("the stored outcome was not taken: %d calls", calls)
	}
	// the helper itself called again, as a controller that died before reading would
	dir := filepath.Dir(r.Copy(right.RunID))
	if err := r.writeCall(right, answer); err != nil {
		t.Fatal(err)
	}
	if status, err := launch(ctx, right.RunID, dir); err != nil || status != 0 {
		t.Fatalf("a second call: %d %v", status, err)
	}
	// an answer as large as a job stores, the block at its end: the helper gets its end
	large, answer := run(strings.Repeat("d", 32), "", "large")
	line := strings.Repeat("é", 500) + "\n"
	answer = strings.Repeat(line, (1<<20-len(answer))/len(line)) + answer
	if state, class, ok := r.Report(ctx, large, answer); !ok || state != ReportApplied || class != "" {
		t.Fatalf("a large answer: %q %q %v", state, class, ok)
	}
	wrong, answer := run(strings.Repeat("b", 32), strings.Repeat("0", 32), "not-joined")
	if state, class, ok := r.Report(ctx, wrong, answer); !ok || state != ReportNone || class != "" {
		t.Fatalf("a wrong mark: %q %q %v", state, class, ok)
	}
}
