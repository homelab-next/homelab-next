// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/accept"
	"github.com/homelab-next/homelab-next/orchestrator/internal/backends"
	"github.com/homelab-next/homelab-next/orchestrator/internal/events"
	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// The acceptance events (schemas/events/agent.job.accepted, agent.job.rejected): published through
// the outbox in the transaction of the terminal state change, after failed and finished, for a run
// whose profile has an acceptance contract and whose checks were all measured (an unchecked run
// publishes neither: nothing was decided). They carry names, counts and codes only.
const (
	EventJobAccepted = "homelabnext.agent.job.accepted"
	EventJobRejected = "homelabnext.agent.job.rejected"
)

// AcceptanceEventData is the data of agent.job.accepted and agent.job.rejected.
type AcceptanceEventData struct {
	RunID           string  `json:"run_id"`
	AgentKey        string  `json:"agent_key"`
	ProfileRevision *string `json:"profile_revision"`
	// Shadow is the run's lane (a shadow-lane run), as on the other job events; Mode is the
	// contract's mode (accept.ModeShadow records only, accept.ModeEnforce fails a reject).
	Shadow       bool     `json:"shadow"`
	Mode         string   `json:"mode"`
	ChecksFailed []string `json:"checks_failed"`
	// Verdict is an enum token parsed from the answer's VERDICT line: page, no-page,
	// could-not-measure or none.
	Verdict   string `json:"verdict"`
	Resubmits int    `json:"resubmits"`
}

// acceptanceEvent builds the acceptance event of j's record, or false when j has none, its state
// is unchecked, or a value does not fit the schema (the row keeps the raw record).
func acceptanceEvent(source string, j *store.Job, at time.Time) (events.Event, bool) {
	rec, ok := accept.DecodeRecord(j.Acceptance)
	if !ok || !isSlug(j.AgentKey, 64) {
		return events.Event{}, false
	}
	var typ string
	switch rec.State {
	case accept.StateAccepted:
		typ = EventJobAccepted
	case accept.StateRejected:
		typ = EventJobRejected
	default:
		return events.Event{}, false
	}
	if rec.Mode != accept.ModeShadow && rec.Mode != accept.ModeEnforce {
		return events.Event{}, false
	}
	switch rec.Verdict {
	case accept.VerdictPage, accept.VerdictNoPage, accept.VerdictCouldNotMeasure, accept.VerdictNone:
	default:
		return events.Event{}, false
	}
	failed := make([]string, 0, len(rec.ChecksFailed))
	for _, id := range rec.ChecksFailed {
		if !isSlug(id, 64) {
			return events.Event{}, false
		}
		failed = append(failed, id)
	}
	d := AcceptanceEventData{
		RunID: j.RunID, AgentKey: j.AgentKey, ProfileRevision: orNull(j.ProfileRevision, isRevision),
		Shadow: j.Shadow, Mode: rec.Mode, ChecksFailed: failed, Verdict: rec.Verdict, Resubmits: j.Resubmits,
	}
	e, err := jobScopedEvent(source, typ, j.RunID, at, d)
	if err != nil {
		return events.Event{}, false
	}
	return e, true
}

// verifyAcceptance runs the profile's acceptance contract over a run that exited cleanly, records
// the result on the job and returns the failure reason when the run must fail: the contract is in
// enforce mode and rejected it. In shadow mode, or with no contract, it returns "" and the job's
// state is untouched. The result is returned too (zero with no contract).
func (sch *Scheduler) verifyAcceptance(job *store.Job, prof *profile.Profile, res *backends.Result, start time.Time) (string, accept.Result) {
	c := sch.cfg.Acceptance[job.AgentKey]
	if c == nil {
		return "", accept.Result{}
	}
	shared, err := sch.cfg.Store.OverlapsAnotherRun(job.RunID, start)
	if err != nil {
		sch.logf("queue: run=%s cannot tell whether another run of the agent was going: %v", job.RunID, err)
	}
	r := c.Evaluate(accept.Input{
		TreeRoot: sch.cfg.TreeRoot, Prefix: prof.FindingsPrefix(job.Shadow), Start: start, Shared: shared,
		Answer: boundText(res.Response, MaxResponseBytes),
	})
	if err := sch.cfg.Store.UpdateAcceptance(job.RunID, r.Record().Encode()); err != nil {
		sch.logf("queue: run=%s cannot record the acceptance result: %v", job.RunID, err)
	}
	sch.logf("queue: run=%s agent=%s acceptance %s mode=%s verdict=%s failed=%v unchecked=%v",
		job.RunID, job.AgentKey, r.State, r.Mode, r.Verdict, r.Failed, r.Unchecked)
	if r.State == accept.StateRejected && c.Mode == accept.ModeEnforce {
		return c.FailureReason(r), r
	}
	return "", r
}
