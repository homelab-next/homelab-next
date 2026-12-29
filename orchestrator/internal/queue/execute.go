// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/accept"
	"github.com/homelab-next/homelab-next/orchestrator/internal/backends"
	"github.com/homelab-next/homelab-next/orchestrator/internal/inference"
	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/prompt"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runpack"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// MaxResponseBytes bounds the answer stored for a job (and so what GET /jobs/{id} returns): a
// longer answer is cut at a character boundary, with a marker saying so.
const MaxResponseBytes = 1 << 20

// DefaultJobCeiling bounds a job whose pool sets no job deadline (Pool.JobTimeout() == 0: the
// configuration has neither runner.job_timeout_seconds nor runner.timeout_seconds), so no job runs
// without one. Config.JobCeiling overrides it.
const DefaultJobCeiling = 6 * time.Hour

// MaxBackendDownRequeues bounds how often one job goes back to the queue because every backend it
// may use was down; the next time it fails backend-down. Each admission gets the job's deadline
// afresh, so the requeues bound the job's total time too: at most this many plus one deadlines.
const MaxBackendDownRequeues = 5

// heartbeatInterval is how often a running job logs that it is still running. A var so a test
// can shorten it.
var heartbeatInterval = 10 * time.Minute

// retryBackoff is the pause before attempt n (n >= 2) of a profile's max_attempts: bounded linear,
// so an attempt that fails at once cannot spin through the budget in milliseconds. A var so tests
// can shorten it.
var retryBackoff = func(attempt int) time.Duration {
	return min(time.Duration(attempt-1)*time.Second, 5*time.Second)
}

// dispatch is what every attempt of one job shares.
type dispatch struct {
	job      *store.Job
	prof     *profile.Profile
	session  runner.Session // the attempt's session, but for its usage path
	usage    string         // the first attempt's usage path; "" = none
	affinity backends.Affinity
	locality backends.Locality
	start    time.Time // when the dispatch began: the findings check wants a newer file
	// packText is the prompt the run pack takes in (prompt.Meta.Dispatch), "" for a dispatch
	// with no pack; wantPack whether this dispatch asks for one; purpose the job's.
	packText, purpose string
	wantPack          bool
	// packParts cut packText (prompt.Meta.Parts), nil unless the profile asks for parts.
	packParts []prompt.Part
}

// execute runs one admitted job to a terminal state (or back to queued). Every transition is a
// compare-and-swap on the state the executor last wrote: one that loses (a cancel moved the row)
// stops it, and nothing it would have written after is written. Nothing here fails the scheduler:
// a job's failure is recorded on the job. reserved is the backend Tick reserved, released exactly
// once on the way out (the claim held then, which a retry may have replaced).
func (sch *Scheduler) execute(ctx context.Context, job *store.Job, reserved string) {
	runID := job.RunID
	// A stop put this admission back in the queue; a later pass may own the row by now.
	if errors.Is(context.Cause(ctx), errFleetStopped) {
		sch.release(reserved, runID)
		return
	}
	if err := sch.cfg.Store.UpdateState(runID, store.StateAdmitted, store.StateRunning); err != nil {
		sch.release(reserved, runID)
		sch.logf("queue: run=%s cannot mark running: %v", runID, err)
		return
	}
	requeued := false
	// deferred first, so it runs last: the state is written, the capacity released and the
	// event out before the report is looked at (ADR-0068 decision 8)
	defer func() {
		if !requeued && sch.cfg.Reports != nil {
			sch.cfg.Reports.Finished(runID)
		}
	}()
	defer func() {
		if !requeued {
			sch.emitTerminal(runID)
		}
	}()
	defer func() { sch.release(reserved, runID) }()
	defer sch.takeWaitCause(runID)

	// Admission's row carries no task text (store.ListForAdmission); the executor reads its own.
	full, err := sch.cfg.Store.GetJob(runID)
	if err != nil {
		sch.failRunning(runID, "the job's row cannot be read")
		sch.logf("queue: run=%s cannot read its row: %v", runID, err)
		return
	}
	job = full
	// a run queued before the upgrade has none, and without one it would get no token
	if job.TraceID == "" {
		if job.TraceID, err = sch.cfg.Store.EnsureTrace(runID); err != nil {
			sch.logf("queue: run=%s gets no trace: %v", runID, err)
		}
	}

	prof, err := sch.resolve(job.AgentKey)
	if err != nil {
		sch.failRunning(runID, "no profile is registered for agent key "+job.AgentKey)
		return
	}
	// what the prompt and the run's token name is no longer than the run has
	prof = prof.WithinRuntime(sch.jobDeadline())
	d, reason := sch.prepare(ctx, job, prof)
	if reason != "" {
		sch.failRunning(runID, reason)
		return
	}
	// A stop file set since the last pass: no session starts.
	if sch.stopped() {
		sch.cancelForStop(runID)
		return
	}
	// A memory pass's budgets, its runtime with them, are known only from its pack, so its pack is
	// built first, inside the controller's own deadline.
	pass := job.Purpose == runpack.PurposeConsolidate
	if pass {
		held, done := context.WithTimeout(ctx, sch.jobDeadline())
		reason := sch.holdPack(held, d)
		done()
		if reason != "" {
			sch.failRunning(runID, reason)
			return
		}
		prof = d.prof
	}
	// The job's deadline bounds its whole attempt chain, every max_attempts retry included: it
	// goes on the context once, here, so a retry gets no fresh budget.
	limit, started := sch.runLimit(job, prof)
	ctx, cancel := context.WithTimeoutCause(ctx, limit, prof.RuntimeCause(sch.jobDeadline()))
	defer cancel()
	if started != nil {
		ctx = backends.WithStarted(ctx, started)
	}
	// The pack is built before anything of the session starts, inside the job's deadline.
	if !pass {
		if reason := sch.holdPack(ctx, d); reason != "" {
			sch.failRunning(runID, reason)
			return
		}
	}
	if sch.stopped() {
		sch.cancelForStop(runID)
		return
	}
	release := sch.issue(ctx, d)
	defer release()
	// the pool asks before every session it starts, a fallover's and the cloud leg's included
	ctx = backends.WithHalt(ctx, sch.stopped)
	if spent := sch.refusedCheck(d); spent != nil {
		ctx = backends.WithSpent(ctx, spent)
	}
	res, attempt, outcome, err := sch.attempts(ctx, d, &reserved)
	// a session that finished as the backstop cancelled it keeps its success
	over := overBudgetOf(ctx)
	if over != "" && err != nil && !errors.Is(err, runner.BudgetExhausted) {
		err = fmt.Errorf("%w (the backstop: %s past the budget): %w", runner.BudgetExhausted, over, err)
	}
	if outcome == retryRequeued {
		requeued = true
		sch.recordToolCalls(d, res) // the run may be cancelled before it runs again
		return
	}
	if err != nil && sch.requeueBackendDown(d, err, attempt, &reserved) {
		requeued = true
		sch.recordToolCalls(d, res)
		return
	}
	class := ""
	if err != nil {
		class = classify(ctx, err, res)
	}
	// the class of a spent budget stands whatever ended the context after it
	if err != nil && over != "" {
		class = store.FailureBudget
	}
	if class == store.FailureBudget && errors.Is(err, runner.BudgetExhausted) {
		name := over
		if name == "" {
			name, _ = res.Usage["budget_exhausted"].(string)
		}
		if name != "" {
			if uerr := sch.cfg.Store.SetBudgetExhausted(runID, name); uerr != nil {
				sch.logf("queue: run=%s cannot record the spent budget: %v", runID, uerr)
			}
		}
	}
	if class == store.FailureDeadline {
		res.LocalFailedReason = profile.NameRuntimeLimit(ctx, res.LocalFailedReason)
	}
	sch.record(runID, res, err, class)
	sch.recordToolCalls(d, res)
	sch.mu.Lock()
	entry := sch.execs[runID]
	sch.mu.Unlock()
	sch.checkCovered(entry, res)
	if err != nil {
		sch.fail(ctx, d, res, err, class, attempt)
		return
	}
	// A pass has no tool, so it writes no finding and its answer is not the profile's work: its
	// acceptance contract and the findings check are for the profile's ordinary runs.
	if pass {
		if uerr := sch.cfg.Store.UpdateState(runID, store.StateRunning, store.StateDone); uerr != nil {
			sch.logf("queue: run=%s cannot mark done: %v", runID, uerr)
		}
		return
	}
	reason, verified := sch.verifyAcceptance(job, prof, res, d.start)
	if reason != "" {
		sch.logf("queue: run=%s agent=%s %s", runID, job.AgentKey, reason)
		if uerr := sch.cfg.Store.UpdateExecutionResult(runID, res.UsedCloud, res.LocalAttempts, reason, boundText(res.Response, MaxResponseBytes)); uerr != nil {
			sch.logf("queue: run=%s cannot record the result: %v", runID, uerr)
		}
		if uerr := sch.cfg.Store.UpdateStateClass(runID, store.StateRunning, store.StateFailed, store.FailureRejected); uerr != nil {
			sch.logf("queue: run=%s cannot mark failed: %v", runID, uerr)
		}
		return
	}
	// A contract whose finding check allows no finding (min 0) says a quiet run writes none, unless
	// the contract rejected this run (a PAGE answer that needs a finding, say), in either mode.
	ok, checked := sch.findingWritten(prof, job.Shadow, d.start)
	quiet := sch.cfg.Acceptance[job.AgentKey].AllowsNoFinding() && verified.State != accept.StateRejected
	missing := checked && !ok && !quiet
	if missing && sch.cfg.FindingsRecordOnly {
		sch.logf("queue: run=%s agent=%s findings check: wrote nothing under %s; it would fail (findings_check: record)",
			runID, job.AgentKey, prof.FindingsPrefix(job.Shadow))
		missing = false
	}
	if missing {
		reason := store.FailureHandlerError + ": the run ended cleanly but wrote nothing under its findings prefix " + prof.FindingsPrefix(job.Shadow)
		sch.logf("queue: run=%s agent=%s %s", runID, job.AgentKey, reason)
		if uerr := sch.cfg.Store.UpdateExecutionResult(runID, res.UsedCloud, res.LocalAttempts, reason, ""); uerr != nil {
			sch.logf("queue: run=%s cannot record the result: %v", runID, uerr)
		}
		if uerr := sch.cfg.Store.UpdateStateClass(runID, store.StateRunning, store.StateFailed, store.FailureHandlerError); uerr != nil {
			sch.logf("queue: run=%s cannot mark failed: %v", runID, uerr)
		}
		return
	}
	if uerr := sch.cfg.Store.UpdateState(runID, store.StateRunning, store.StateDone); uerr != nil {
		sch.logf("queue: run=%s cannot mark done: %v", runID, uerr)
	}
}

// jobDeadline is the pool's job deadline, or the ceiling when the pool sets none.
func (sch *Scheduler) jobDeadline() time.Duration {
	return JobLimit(sch.cfg.Pool.JobTimeout(), sch.cfg.JobCeiling)
}

// JobLimit is a job's deadline from the pool's job timeout and Config.JobCeiling, either 0 when
// unset.
func JobLimit(pool, ceiling time.Duration) time.Duration {
	if pool > 0 {
		return pool
	}
	if ceiling > 0 {
		return ceiling
	}
	return DefaultJobCeiling
}

// recallTask replaces the routine pass of a profile an active recall addresses. The recall's own
// text is in the prompt's facts, as data.
const recallTask = "An incident recall is active; its name and your part in it are in the facts below, as data. " +
	"Acknowledge it with recall.ack, then do your part as far as your role allows, in place of your routine pass. " +
	"A finding you file names the recall."

// prepare builds what every attempt shares, or returns why the job cannot run (a class-prefixed
// reason) before any attempt starts: no task, a run id the gateway tag refuses, a prompt that
// cannot be built, grants that do not render, no toolsets.
func (sch *Scheduler) prepare(ctx context.Context, job *store.Job, prof *profile.Profile) (*dispatch, string) {
	runID := job.RunID
	start := time.Now()
	// A pass never runs without its pack: it would run with its profile's tools.
	pass := job.Purpose == runpack.PurposeConsolidate
	wantPack := sch.wantsPack(prof)
	if job.Purpose != "" && (!pass || !wantPack) {
		return nil, "pack-off"
	}
	lane := runner.LaneReal
	if job.Shadow {
		lane = runner.LaneShadow
	}
	// The profile's standing charter is always kept; a job's supplied task is added under it.
	task := prof.DefaultTaskDescription
	if job.TaskDescription != "" {
		if task == "" {
			task = job.TaskDescription
		} else {
			task += "\n\n## Task for this run\n\n" + job.TaskDescription
		}
	}
	var recalled *prompt.Recall
	if sch.cfg.Recall != nil && !pass {
		if name, part, drill, ok := sch.cfg.Recall.For(job.AgentKey); ok {
			recalled = &prompt.Recall{Name: name, Part: part, Drill: drill}
			sch.cfg.Recall.Note(runID, name)
			// a routine pass is the recall's instead, whatever text the schedule gave it
			if job.Routine {
				task = strings.TrimPrefix(prof.DefaultTaskDescription+"\n\n## Task for this run\n\n"+recallTask, "\n\n")
			}
		}
	}
	if task == "" && !pass {
		return nil, job.AgentKey + " needs a task_description: its profile has no default_task_description"
	}
	// One tag per run: every attempt's session carries it, and the job's finished record derives
	// the same value from the same prefix and run id (OutboxEventBuilder). A run id it refuses
	// fails the job here: no session ever runs untagged.
	tag, err := inference.GatewayTag(sch.cfg.GatewayTagPrefix, runID)
	if err != nil {
		return nil, "the run id cannot carry a gateway tag, so no session may start"
	}
	factsFile := sch.cfg.ReferenceFactsFile
	if only := sch.cfg.ReferenceFactsAgents; len(only) > 0 && !slices.Contains(only, prof.AgentKey) {
		factsFile = ""
	}
	// A pass's prompt is its pack's alone, so none is built for it here.
	var text string
	var meta prompt.Meta
	if !pass {
		if text, meta, err = prompt.Build(ctx, prompt.Input{
			ForPack:   wantPack,
			Profile:   *prof,
			Index:     sch.cfg.Lessons,
			Task:      task,
			Lane:      lane,
			Contracts: sch.cfg.Contracts,

			KeyringDir: sch.cfg.KeyringDir,

			MemoryIndexDir: sch.cfg.MemoryIndexDir,
			MemoryIndexUID: sch.cfg.MemoryIndexUID,
			Systems:        sch.cfg.ProfileSystems[prof.AgentKey],
			FullRunbooks:   sch.cfg.RunbooksFull,
			Recall:         recalled,
			Logf:           sch.logf,

			ReferenceFactsFile: factsFile,
			MaxFacts:           sch.cfg.MaxFacts,
			MaxFactChars:       sch.cfg.MaxFactChars,
		}); err != nil {
			return nil, fmt.Sprintf("the prompt cannot be built: %v", err)
		}
		if meta.MemoryNotice != "" {
			sch.counters.memoryLeftOutOf(job.AgentKey, meta.MemoryNotice)
		}
		memory := prompt.MemoryIndexRef{}
		if meta.MemoryIndex != nil {
			memory = *meta.MemoryIndex
		}
		// The memory index changes under a queued job, so its record follows the prompt that was
		// built for this dispatch.
		if uerr := sch.cfg.Store.UpdateMemoryProvenance(runID, memory.Digest, memory.BlockSHA256, meta.MemoryNotice); uerr != nil {
			sch.logf("queue: run=%s cannot record the memory index's provenance: %v", runID, uerr)
		}
		// A job requeued and admitted again keeps the rest of the provenance of its first dispatch.
		if job.PromptSHA256 == "" {
			if uerr := sch.cfg.Store.UpdatePromptProvenance(runID, store.PromptProvenance{
				LessonIDs: meta.LessonUIDs, RunbookIDs: meta.RunbookUIDs, FactIDs: meta.FactIDs, FactsNotice: meta.FactsNotice,
				SHA256: meta.SHA256, Bytes: meta.Bytes,
			}); uerr != nil {
				sch.logf("queue: run=%s cannot record the prompt's provenance: %v", runID, uerr)
			}
		}
	}
	// A profile with no grants block runs with the runner's own server set (nil); one with grants
	// gets exactly its lane's rendered servers.
	var servers map[string]runner.Server
	if !prof.Grants.IsZero() {
		if sch.cfg.Grants == nil {
			return nil, job.AgentKey + " declares grants and no grants catalog is configured"
		}
		servers, err = sch.cfg.Grants.Render(prof.Grants.Lane(job.Shadow), prof.GrantOwner(job.Shadow))
		if err != nil {
			return nil, fmt.Sprintf("%s grants do not render: %v", job.AgentKey, err)
		}
	}
	toolsets, err := prof.LaneToolsets(lane)
	if err != nil {
		return nil, fmt.Sprintf("%s toolsets: %v", job.AgentKey, err)
	}
	if len(toolsets) == 0 && !pass {
		return nil, fmt.Sprintf("%s has no toolsets for the %s lane", job.AgentKey, lane)
	}
	if uerr := sch.cfg.Store.UpdateProfileRevision(runID, prof.Revision); uerr != nil {
		sch.logf("queue: run=%s cannot record the profile revision: %v", runID, uerr)
	}
	usage := ""
	if sch.cfg.UsageDir != "" {
		// One directory per run, so a runner can give a session write access to its own run's
		// reports only, and no session can write a file another run's sum would read.
		if merr := os.MkdirAll(runUsageDir(sch.cfg.UsageDir, runID), 0o700); merr != nil {
			sch.logf("queue: run=%s no usage report: cannot create the usage directory: %v", runID, merr)
		} else {
			usage = filepath.Join(runUsageDir(sch.cfg.UsageDir, runID), runID+".json")
		}
	}
	return &dispatch{
		job:  job,
		prof: prof,
		session: runner.Session{
			RunID:      runID,
			AgentKey:   job.AgentKey,
			Lane:       lane,
			Prompt:     text,
			Toolsets:   toolsets,
			Servers:    servers,
			GatewayTag: tag,
			Budgets:    sessionBudgets(prof),
			Purpose:    job.Purpose,
		},
		wantPack:  wantPack,
		packText:  meta.Dispatch,
		packParts: meta.Parts,
		purpose:   job.Purpose,
		usage:     usage,
		affinity:  backends.AffinityOf(prof.BackendAffinity),
		locality:  backends.LocalityOf(prof.LocalOnly),
		start:     start,
	}, ""
}

// attempts runs the attempt chain up to the profile's max_attempts, each under ctx (the job's
// deadline), keeping the run id. It returns the last Call's result and error, the last attempt's
// number, and retryRequeued when a drain put the job back in the queue.
func (sch *Scheduler) attempts(ctx context.Context, d *dispatch, reserved *string) (*backends.Result, int, retryDecision, error) {
	runID := d.job.RunID
	maxAttempts := max(d.prof.MaxAttempts, 1)
	start := time.Now()
	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(heartbeatInterval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				sch.logf("queue: run=%s agent=%s still running after %s", runID, d.job.AgentKey, time.Since(start).Round(time.Second))
			}
		}
	}()
	var res *backends.Result
	var err error
	// A job requeued between attempts (a drain) resumes its count.
	first := d.job.Attempts + 1
	attempt := first
	for ; ; attempt++ {
		if attempt > first {
			switch sch.retryGate(ctx, d, reserved, attempt) {
			case retryStop:
				attempt--
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					err = fmt.Errorf("%w (before attempt %d): %w", backends.ErrJobDeadline, attempt+1, err)
				}
				return res, attempt, retryStop, err
			case retryRequeued:
				return res, attempt - 1, retryRequeued, err
			}
		}
		s := d.session
		s.UsagePath = attemptUsagePath(d.usage, attempt)
		s.Trace = traceparent(d.job.TraceID)
		res, err = sch.cfg.Pool.Call(ctx, s, d.locality, d.affinity, *reserved)
		if res == nil {
			res = &backends.Result{}
		}
		sch.cfg.Tokens.Scrub(runID, res)
		if uerr := sch.cfg.Store.UpdateAttempts(runID, attempt); uerr != nil {
			sch.logf("queue: run=%s cannot record the attempt count: %v", runID, uerr)
		}
		if errors.Is(err, backends.ErrStopped) {
			sch.cancelForStop(runID)
			return res, attempt, retryStop, err
		}
		if err == nil || attempt >= maxAttempts || !mayRetryAttempt(ctx, err) {
			// Another attempt was due and the job's deadline ended it: that is the class, whatever
			// the last attempt failed with as the deadline passed.
			if err != nil && attempt < maxAttempts && !spentBudget(err) && errors.Is(ctx.Err(), context.DeadlineExceeded) {
				err = fmt.Errorf("%w (before attempt %d): %w", backends.ErrJobDeadline, attempt+1, err)
			}
			return res, attempt, retryGo, err
		}
		sch.logf("queue: run=%s attempt %d/%d failed (%s), retrying", runID, attempt, maxAttempts, res.LocalFailedReason)
	}
}

// retryDecision is retryGate's verdict on the next attempt.
type retryDecision int

const (
	retryGo       retryDecision = iota // run the next attempt
	retryStop                          // stop: the job is no longer ours to run, or its time is up
	retryRequeued                      // the job went back to queued (its backend was drained)
)

// retryGate runs before every attempt after the first: the backoff (ended early by the job's
// context), then the row must still read running (a cancel moves it before it cancels the
// context, and an attempt that failed in between must not start another session), then a drained
// reservation is given back and admission runs again; when nothing else has room the job goes
// back to queued, its attempts kept, and waits like any job on a drained backend.
func (sch *Scheduler) retryGate(ctx context.Context, d *dispatch, reserved *string, attempt int) retryDecision {
	runID := d.job.RunID
	if wait := retryBackoff(attempt); wait > 0 {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return retryStop
		case <-t.C:
		}
	}
	if ctx.Err() != nil {
		return retryStop
	}
	if sch.stopped() {
		sch.cancelForStop(runID)
		return retryStop
	}
	cur, err := sch.cfg.Store.GetJob(runID)
	if err != nil {
		sch.logf("queue: run=%s cannot read the job before attempt %d, not retrying: %v", runID, attempt, err)
		return retryStop
	}
	if cur.State != store.StateRunning {
		sch.logf("queue: run=%s is %s before attempt %d: no further attempt", runID, cur.State, attempt)
		return retryStop
	}
	if *reserved == "" || !sch.cfg.Pool.Drained(*reserved) {
		return retryGo
	}
	drained := *reserved
	sch.release(drained, runID)
	*reserved = ""
	if next, ok := sch.reserve(ctx, d.job, d.prof); ok {
		*reserved = next
		sch.logf("queue: run=%s backend %s was drained before attempt %d: retrying on %q", runID, drained, attempt, next)
		return retryGo
	}
	if err := sch.cfg.Store.UpdateState(runID, store.StateRunning, store.StateQueued); err != nil {
		sch.logf("queue: run=%s backend %s was drained before attempt %d and the job cannot go back to the queue: %v", runID, drained, attempt, err)
		return retryStop
	}
	sch.logf("queue: run=%s backend %s was drained before attempt %d: back to queued with %d attempt(s) spent", runID, drained, attempt, attempt-1)
	return retryRequeued
}

// runUsageDir is runID's own usage directory under base. The run id is one the gateway tag
// accepted, so it is one path segment.
func runUsageDir(base, runID string) string { return filepath.Join(base, runID) }

// attemptUsagePath is attempt n's usage path: base for the first, base with ".aN" before its
// ".json" after. The pool derives one path per leg from it (backends.LegUsagePath).
func attemptUsagePath(base string, attempt int) string {
	if base == "" || attempt <= 1 {
		return base
	}
	return strings.TrimSuffix(base, ".json") + fmt.Sprintf(".a%d.json", attempt)
}

// record writes what the attempt chain left: the result (the answer only on success, bounded),
// the backend and the usage report summed over every session of the run, and the call sizing.
// Each write is best effort: an audit field that cannot be written never fails the job.
func (sch *Scheduler) record(runID string, res *backends.Result, callErr error, class string) {
	if sch.cfg.UsageDir != "" {
		if total, ok := sumRunUsage(runUsageDir(sch.cfg.UsageDir, runID), runID, res.Usage); ok {
			res.Usage = total
		}
	}
	// On a failure the Result is the last attempt's session (its usage, stderr and exit code),
	// and its Response may be a failure report: it is never the job's answer.
	answer := ""
	reason := res.LocalFailedReason
	if callErr == nil {
		answer = boundText(res.Response, MaxResponseBytes)
	} else {
		reason = classReason(class, res)
	}
	if uerr := sch.cfg.Store.UpdateExecutionResult(runID, res.UsedCloud, res.LocalAttempts, reason, answer); uerr != nil {
		sch.logf("queue: run=%s cannot record the result: %v", runID, uerr)
	}
	if uerr := sch.cfg.Store.UpdateTelemetry(runID, res.LocalBackendUsed, usageTokenCounts(res.Usage)); uerr != nil {
		sch.logf("queue: run=%s cannot record the telemetry: %v", runID, uerr)
	}
	if uf, ok := usageFields(res.Usage); ok || res.SessionID != "" {
		if res.SessionID != "" {
			uf.SessionID = res.SessionID
		}
		if uerr := sch.cfg.Store.UpdateUsageFields(runID, uf); uerr != nil {
			sch.logf("queue: run=%s cannot record the usage report: %v", runID, uerr)
		}
	}
	sch.persistCallSizing(runID, res.Usage)
}

// persistCallSizing writes the run's per-call sizing and why it waited, when either is known.
func (sch *Scheduler) persistCallSizing(runID string, usage map[string]any) {
	cs, _ := usageCallSizing(usage)
	cs.WaitCause = sch.takeWaitCause(runID)
	if cs.LastCallPromptTokens == nil && cs.MaxCallPromptTokens == nil && cs.MaxTokensRequested == nil && cs.WaitCause == "" {
		return
	}
	if err := sch.cfg.Store.UpdateCallSizing(runID, cs); err != nil {
		sch.logf("queue: run=%s cannot record the call sizing: %v", runID, err)
	}
}

// requeueBackendDown puts a local-only job whose every eligible backend was found down back in
// the queue, its run id kept: it did no work, and admission holds it there until a backend is up.
// The attempt does not count: neither against max_attempts nor as a first attempt spent (the
// count goes back to what it was), and nothing of it is recorded. After MaxBackendDownRequeues
// requeues the job fails backend-down instead. It reports whether it requeued.
func (sch *Scheduler) requeueBackendDown(d *dispatch, callErr error, attempt int, reserved *string) bool {
	if d.locality != backends.LocalOnly || !backends.IsBackendDown(callErr) || !mayAutoRequeue(callErr) {
		return false
	}
	runID := d.job.RunID
	sch.mu.Lock()
	n := sch.requeues[runID]
	sch.mu.Unlock()
	if n >= MaxBackendDownRequeues {
		sch.logf("queue: run=%s lost its backends %d times: failing it backend-down", runID, n+1)
		return false
	}
	// The claim goes back before the row reads queued, as a drained retry's does: once queued, a
	// pass may admit the run again and reserve under its run id, and a release after that would
	// drop the new claim.
	sch.release(*reserved, runID)
	*reserved = ""
	// The row goes back and the attempt is uncounted in one store operation: a pass that admits
	// the run between two writes would run it with the attempt it gave back still counted.
	if err := sch.cfg.Store.Requeue(runID, store.StateRunning, attempt-1); err != nil {
		sch.logf("queue: run=%s lost its backends and cannot go back to the queue: %v", runID, err)
		return false
	}
	sch.mu.Lock()
	if sch.requeues == nil {
		sch.requeues = map[string]int{}
	}
	sch.requeues[runID] = n + 1
	sch.mu.Unlock()
	sch.logf("queue: run=%s agent=%s local-only, every eligible backend is down: back to queued until one is up (%d of %d)", runID, d.job.AgentKey, n+1, MaxBackendDownRequeues)
	return true
}

// fail records the job's failure with its class and, when the environment is to blame, its one
// automatic retry, created in the failing transaction so the failed event already names it. A
// lost compare-and-swap (a cancel owns the outcome) creates no retry.
func (sch *Scheduler) fail(ctx context.Context, d *dispatch, res *backends.Result, callErr error, class string, attempt int) {
	job := d.job
	sch.logf("queue: run=%s agent=%s failed: %s", job.RunID, job.AgentKey, classReason(class, res))
	var retry *store.Job
	if mayAutoRequeue(callErr) && isSignalKill(callErr, res) {
		// One extra run after a kill, and only for a job whose profile did not already spend
		// more attempts: max_attempts > 1 has had its extra run.
		switch {
		case attempt > 1:
			sch.logf("queue: run=%s was killed on attempt %d: its profile's retries spent its budget, no automatic retry", job.RunID, attempt)
		case job.RetryOfRunID != "":
			sch.logf("queue: run=%s, a retry of %s, was killed too: no further retry", job.RunID, job.RetryOfRunID)
		default:
			retry = retryOf(job)
		}
	}
	if retry == nil && errors.Is(ctx.Err(), context.Canceled) && !errors.Is(context.Cause(ctx), errFleetStopped) && !spentSessionBudget(callErr) && attempt <= 1 &&
		job.RetryOfRunID == "" && !sch.identicalQueued(job) {
		// The controller is shutting down (an operator's cancel moved the row first, so its CAS
		// below loses and nothing is created): the job ran into no fault of its own. Bounded like
		// a kill's retry: one, for a first-attempt job that is no retry itself.
		retry = retryOf(job)
	}
	retried, retryErr, err := sch.cfg.Store.FailWithRetry(job.RunID, store.StateRunning, class, retry)
	switch {
	case err != nil:
		sch.logf("queue: run=%s cannot mark failed: %v", job.RunID, err)
	case retryErr != nil:
		sch.logf("queue: run=%s failed; its automatic retry was not created: %v", job.RunID, retryErr)
	case retried:
		sch.logf("queue: run=%s failed (%s); retried as run=%s", job.RunID, class, retry.RunID)
	}
}

// identicalQueued reports whether a queued job of the same submitter, agent, task and lane
// already waits.
func (sch *Scheduler) identicalQueued(job *store.Job) bool {
	queued, err := sch.cfg.Store.ListForAdmission(store.StateQueued)
	if err != nil {
		return false
	}
	k := keyOf(job)
	for _, q := range queued {
		if keyOf(q) == k {
			return true
		}
	}
	return false
}

// retryOf is the scheduler's automatic retry of job: a new run replaying its task, lane and
// priority, owned by its submitter.
func retryOf(job *store.Job) *store.Job {
	return &store.Job{
		RunID:           NewRunID(),
		AgentKey:        job.AgentKey,
		ProfileID:       job.ProfileID,
		Priority:        job.Priority,
		State:           store.StateQueued,
		Shadow:          job.Shadow,
		CreatedAt:       time.Now().UTC(),
		TaskDescription: job.TaskDescription,
		Purpose:         job.Purpose,
		Routine:         job.Routine,
		RetryOfRunID:    job.RunID,
		SubmittedBy:     job.SubmittedBy,
		OnBehalfOf:      job.OnBehalfOf,
	}
}

// maxPreparedReason bounds a reason found before any attempt: a grants error can quote a value.
const maxPreparedReason = 512

// failRunning fails a running job for a reason found before any attempt (its configuration or
// its profile's), class handler-error: resubmitting it meets the same configuration.
func (sch *Scheduler) failRunning(runID, reason string) {
	reason = boundText(store.FailureHandlerError+": "+reason, maxPreparedReason)
	sch.logf("queue: run=%s %s", runID, reason)
	if err := sch.cfg.Store.UpdateExecutionResult(runID, false, 0, reason, ""); err != nil {
		sch.logf("queue: run=%s cannot record the result: %v", runID, err)
	}
	if err := sch.cfg.Store.UpdateStateClass(runID, store.StateRunning, store.StateFailed, store.FailureHandlerError); err != nil {
		sch.logf("queue: run=%s cannot mark failed: %v", runID, err)
	}
}
