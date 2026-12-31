// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/accept"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner/runnertest"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

const acceptContract = `
agent_key: watcher
mode: %s
checks:
  - {id: finding-written, kind: finding, min: 1, max: 1}
  - {id: verdict-line, kind: answer_last_line, in: ["VERDICT: PAGE", "VERDICT: NO PAGE", "VERDICT: COULD NOT MEASURE"], message: "the answer must end on a verdict line"}
`

// acceptRig is findingsRig with an acceptance contract of the given mode and the outbox on. The
// step writes a finding and answers.
func acceptRig(t *testing.T, mode, answer string, root string, treeRoot string) *rig {
	t.Helper()
	c, err := accept.Parse([]byte(strings.Replace(acceptContract, "%s", mode, 1)))
	if err != nil {
		t.Fatal(err)
	}
	step := func(ctx context.Context, s runner.Session) (*runner.Result, error) {
		res, err := writeFinding(root, "notes/findings/watcher/")(ctx, s)
		if err != nil {
			return nil, err
		}
		res.Response = answer
		return res, nil
	}
	return newRig(t, rigOptions{runner: runnertest.New(step), profiles: profileWith(findingsProfile), outbox: true,
		tweak: func(cfg *Config) {
			cfg.TreeRoot = treeRoot
			cfg.Acceptance = map[string]*accept.Contract{"watcher": c}
		}})
}

func TestAcceptance_AcceptedRunPublishesAccepted(t *testing.T) {
	root := t.TempDir()
	r := acceptRig(t, accept.ModeShadow, "checked\nVERDICT: PAGE", root, root)
	r.submit("run-1", defaultProfile)
	r.tick()
	if j := r.job("run-1"); j.State != store.StateDone {
		t.Fatalf("job = %s %q", j.State, j.LocalFailedReason)
	}
	evs := outboxEvents(t, r.st, "run-1")
	e := evs[EventJobAccepted]
	if e == nil || evs[EventJobRejected] != nil {
		t.Fatalf("events = %v", evs)
	}
	assertFits(t, e, "agent.job.accepted")
	d := e["data"].(map[string]any)
	if d["verdict"] != "page" || d["mode"] != "shadow" || d["shadow"] != false || d["agent_key"] != "watcher" || len(d["checks_failed"].([]any)) != 0 {
		t.Fatalf("accepted data = %v", d)
	}
}

// Shadow mode records and publishes a reject and leaves the job as it ended.
func TestAcceptance_ShadowRejectChangesNothing(t *testing.T) {
	root := t.TempDir()
	r := acceptRig(t, accept.ModeShadow, "no verdict line here", root, root)
	r.submit("run-1", defaultProfile)
	r.tick()
	j := r.job("run-1")
	if j.State != store.StateDone || j.FailureClass != "" || j.ResponseBody != "no verdict line here" {
		t.Fatalf("job = %s %q %q", j.State, j.FailureClass, j.ResponseBody)
	}
	if rec, ok := accept.DecodeRecord(j.Acceptance); !ok || rec.State != accept.StateRejected || rec.Verdict != "none" {
		t.Fatalf("record = %q", j.Acceptance)
	}
	evs := outboxEvents(t, r.st, "run-1")
	e := evs[EventJobRejected]
	if e == nil || evs[EventJobAccepted] != nil || evs[EventJobFailed] != nil {
		t.Fatalf("events = %v", evs)
	}
	assertFits(t, e, "agent.job.rejected")
	d := e["data"].(map[string]any)
	if got := d["checks_failed"].([]any); len(got) != 1 || got[0] != "verdict-line" || d["mode"] != "shadow" || d["verdict"] != "none" {
		t.Fatalf("rejected data = %v", d)
	}
}

// Enforce mode fails the job with the class rejected, keeps the answer, and publishes failed,
// finished and rejected; the reason names the check and its authored message.
func TestAcceptance_EnforceRejectFailsTheJob(t *testing.T) {
	root := t.TempDir()
	r := acceptRig(t, accept.ModeEnforce, "no verdict line here", root, root)
	r.submit("run-1", defaultProfile)
	r.tick()
	j := r.job("run-1")
	if j.State != store.StateFailed || j.FailureClass != store.FailureRejected || j.ResponseBody != "no verdict line here" ||
		j.LocalFailedReason != "rejected: verdict-line (the answer must end on a verdict line)" {
		t.Fatalf("job = %s %q %q %q", j.State, j.FailureClass, j.LocalFailedReason, j.ResponseBody)
	}
	if store.RetryableFailureClass(j.FailureClass) {
		t.Fatal("a reject is resubmittable")
	}
	evs := outboxEvents(t, r.st, "run-1")
	failed, finished, rejected := evs[EventJobFailed], evs[EventJobFinished], evs[EventJobRejected]
	if failed == nil || finished == nil || rejected == nil {
		t.Fatalf("events = %v", evs)
	}
	assertFits(t, failed, "agent.job.failed")
	assertFits(t, finished, "agent.job.finished")
	assertFits(t, rejected, "agent.job.rejected")
	if failed["data"].(map[string]any)["reason"] != "rejected" || rejected["data"].(map[string]any)["mode"] != "enforce" {
		t.Fatalf("failed %v rejected %v", failed["data"], rejected["data"])
	}
}

// A run whose findings cannot be measured is unchecked: no reject, no event, the job unchanged,
// even in enforce mode.
func TestAcceptance_UncheckedNeverRejects(t *testing.T) {
	root := t.TempDir()
	r := acceptRig(t, accept.ModeEnforce, "VERDICT: NO PAGE", root, "")
	r.submit("run-1", defaultProfile)
	r.tick()
	j := r.job("run-1")
	if j.State != store.StateDone {
		t.Fatalf("job = %s %q", j.State, j.LocalFailedReason)
	}
	if rec, ok := accept.DecodeRecord(j.Acceptance); !ok || rec.State != accept.StateUnchecked {
		t.Fatalf("record = %q", j.Acceptance)
	}
	evs := outboxEvents(t, r.st, "run-1")
	if evs[EventJobAccepted] != nil || evs[EventJobRejected] != nil {
		t.Fatalf("events = %v", evs)
	}
}

// A second finding beside the run's own rejects a run that was alone, and leaves one that another
// run of the agent overlapped unchecked, in enforce mode too.
func TestAcceptance_AnotherRunsFindingRejectsNobody(t *testing.T) {
	for _, overlapped := range []bool{false, true} {
		root := t.TempDir()
		r := acceptRig(t, accept.ModeEnforce, "VERDICT: NO PAGE", root, root)
		dir := filepath.Join(root, "notes/findings/watcher")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "of-the-other.md"), []byte("---\ntitle: x\n---\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		r.submit("run-1", defaultProfile)
		if overlapped {
			other, began := *r.job("run-1"), time.Now()
			other.RunID, other.IdempotencyKey, other.State, other.StartedAt = "run-0", "", store.StateRunning, &began
			if err := r.st.CreateJob(&other); err != nil {
				t.Fatal(err)
			}
		}
		r.tick()
		j := r.job("run-1")
		rec, ok := accept.DecodeRecord(j.Acceptance)
		if !ok {
			t.Fatalf("record = %q", j.Acceptance)
		}
		want, state := accept.StateRejected, store.StateFailed
		if overlapped {
			want, state = accept.StateUnchecked, store.StateDone
		}
		if rec.State != want || j.State != state {
			t.Errorf("overlapped %v: %s, job %s %q", overlapped, rec.State, j.State, j.LocalFailedReason)
		}
	}
}

// A profile with no contract is not verified, and a failed run is never verified.
func TestAcceptance_NoContractAndFailedRun(t *testing.T) {
	r := newRig(t, rigOptions{outbox: true})
	r.submit("run-1", defaultProfile)
	r.tick()
	if j := r.job("run-1"); j.Acceptance != "" || j.State != store.StateDone {
		t.Fatalf("job = %s %q", j.State, j.Acceptance)
	}
	c, _ := accept.Parse([]byte(strings.Replace(acceptContract, "%s", "enforce", 1)))
	r2 := newRig(t, rigOptions{runner: runnertest.New(runnertest.Fail(runner.Stalled, "no progress")), outbox: true,
		tweak: func(cfg *Config) { cfg.Acceptance = map[string]*accept.Contract{"watcher": c} }})
	r2.submit("run-2", defaultProfile)
	r2.tick()
	if j := r2.job("run-2"); j.Acceptance != "" {
		t.Fatalf("a failed run was verified: %q", j.Acceptance)
	}
}

// The event is built from the record alone; a record that does not fit the schema's vocabulary
// publishes nothing instead of something invalid.
func TestAcceptanceEvent_RefusesWhatDoesNotFit(t *testing.T) {
	good := accept.Record{State: accept.StateRejected, Mode: accept.ModeShadow, Verdict: "page", ChecksFailed: []string{"a-check"}}
	j := &store.Job{RunID: "run-1", AgentKey: "watcher", State: store.StateDone, Acceptance: good.Encode()}
	if _, ok := acceptanceEvent("svc:orchestrator", j, t1); !ok {
		t.Fatal("a good record was refused")
	}
	for name, mod := range map[string]func(*accept.Record){
		"unchecked":    func(r *accept.Record) { r.State = accept.StateUnchecked },
		"bad mode":     func(r *accept.Record) { r.Mode = "loud" },
		"bad verdict":  func(r *accept.Record) { r.Verdict = "maybe" },
		"free text id": func(r *accept.Record) { r.ChecksFailed = []string{"the finding is missing"} },
	} {
		rec := good
		mod(&rec)
		j.Acceptance = rec.Encode()
		if _, ok := acceptanceEvent("svc:orchestrator", j, t1); ok {
			t.Errorf("%s: published", name)
		}
	}
	j.Acceptance = "not json"
	if _, ok := acceptanceEvent("svc:orchestrator", j, t1); ok {
		t.Error("garbage published")
	}
}
