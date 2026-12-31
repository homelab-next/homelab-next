// SPDX-License-Identifier: Apache-2.0

// Package queue is the controller's run queue: it admits queued jobs in priority and aging order,
// never more running than its concurrency, through the backend pool (package backends), and runs
// each admitted job's attempt chain to a terminal state, recording what happened in the store.
//
// The queue decides from typed values only: the pool's sentinel errors (errors.Is), the runner
// classes a Call's Result carries (LocalClass, CloudClass, Attempts), and the store's states. It
// never decides on an error's text or a session's output (TestTheQueueReadsNoErrorText), and the
// reason it stores is the pool's bounded LocalFailedReason behind a class prefix, never the text
// of an error, which can quote a session's output.
//
// Capacity is held only by live work. A run's backend reservation is taken once per admission
// decision, by the one goroutine that admits, and released exactly once when its executor
// returns, however it returns: success, failure, a cancel, the job's deadline, a kill. A restart
// releases everything (the pool's reservations live in memory) and store.ReconcileOrphans settles
// the rows a crash left in flight.
package queue

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/accept"
	"github.com/homelab-next/homelab-next/orchestrator/internal/backends"
	"github.com/homelab-next/homelab-next/orchestrator/internal/fleetstop"
	"github.com/homelab-next/homelab-next/orchestrator/internal/grants"
	"github.com/homelab-next/homelab-next/orchestrator/internal/inference"
	"github.com/homelab-next/homelab-next/orchestrator/internal/lessons"
	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runauth"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// Store is what the scheduler needs of the store; *store.Store implements it. It is an interface
// so a test can wrap the real store and fail one call deterministically.
type Store interface {
	ListByState(state store.State) ([]*store.Job, error)
	// ListForAdmission is ListByState without the text admission never reads (the answer, the
	// failure reason): what a pass reads of the queue.
	ListForAdmission(state store.State) ([]*store.Job, error)
	GetJob(runID string) (*store.Job, error)
	CreateJob(j *store.Job) error
	UpdateState(runID string, from, to store.State) error
	UpdateStateClass(runID string, from, to store.State, class string) error
	FailWithRetry(runID string, from store.State, class string, retry *store.Job) (retried bool, retryErr, err error)
	FailOrphan(runID string, from store.State, reason string) error
	UpdateExecutionResult(runID string, usedCloud bool, localAttempts int, localFailedReason, responseBody string) error
	UpdateTelemetry(runID, localBackendUsed string, c store.TokenCounts) error
	UpdateUsageFields(runID string, u store.UsageFields) error
	UpdateCallSizing(runID string, c store.CallSizing) error
	UpdateToolCalls(runID string, reported, refused int, entries string) error
	ToolEntries(runID string) (string, error)
	UpdateAcceptance(runID, record string) error
	OverlapsAnotherRun(runID string, start time.Time) (bool, error)
	UpdatePromptProvenance(runID string, p store.PromptProvenance) error
	UpdateMemoryProvenance(runID, digest, blockSHA256, notice string) error
	UpdatePackRecord(runID string, p store.PackRecord) error
	UpdateProfileRevision(runID, revision string) error
	UpdateAttempts(runID string, attempts int) error
	SetDeadline(runID string, at time.Time) error
	EnsureTrace(runID string) (string, error)
	SetBudgetExhausted(runID, budget string) error
	Requeue(runID string, from store.State, attempts int) error
	FinishedRuns(agentKey string, since time.Time, limit int) ([]store.FinishedRun, error)
	EmitDeferredFinished(runID string) error
	DeferredFinishedPending() ([]string, error)
}

var _ Store = (*store.Store)(nil)

// Config is a scheduler's dependencies and settings, fixed at New.
type Config struct {
	// Store is the job store (required).
	Store Store
	// Pool admits and runs every job (required): backends.Policy, or a stub in a test.
	Pool backends.Pool
	// Profiles is the profile registry at start; SetProfiles replaces it. A job whose agent key
	// resolves to no profile fails (the API refuses an unknown agent key before it is queued; a
	// reload can still remove one).
	Profiles *profile.Registry
	// Lessons is the registers index the prompt's dispatch context is matched from; nil = none.
	Lessons *lessons.Index
	// KeyringDir is the directory of the key-ring files a prompt's [key-ring] block is read from
	// (prompt.Input.KeyringDir); "" = no block.
	KeyringDir string
	// MemoryIndexDir and MemoryIndexUID are where a prompt's [memory-index] block is read from
	// and who beside root owns it (prompt.Input); "" = no index.
	MemoryIndexDir string
	MemoryIndexUID int
	// Packs has the pack of a run built (ADR-0068) for a profile with prompt_context.run_pack
	// that is local_only and, by PackAgent (nil: every profile), one the agent runner runs.
	// nil = no pack.
	Packs     PackBuilder
	PackAgent func(agentKey string) bool
	// Reports handles the report of a finished run that had a pack (ADR-0068); nil = none.
	Reports *Reporting
	// PackKeepDays is how long a run's records are kept (run_pack.keep_days): a memory pass is
	// given the runs finished within it. 0 is config.DefaultKeepDays.
	PackKeepDays int
	// ProfileSystems maps an agent key to the canonical systems it works on; a record sharing one
	// scores a bonus in the matcher. nil = none.
	ProfileSystems map[string][]string
	// RunbooksFull is how many matched runbooks a prompt renders in full; 0 = none.
	RunbooksFull int
	// ReferenceFactsFile is the reference facts file prompts take facts from
	// (prompt.Input.ReferenceFactsFile), at most MaxFacts in at most MaxFactChars characters; "" =
	// none. ReferenceFactsAgents, when not empty, limits them to these agent keys' runs.
	ReferenceFactsFile     string
	ReferenceFactsAgents   []string
	MaxFacts, MaxFactChars int
	// Contracts are the contracts every prompt carries: nil is prompt.DefaultContracts(), an
	// empty, non-nil slice none (config.Config.PromptContractTexts gives the site's list, loaded
	// once at start).
	Contracts []string
	// Acceptance are the profiles' acceptance contracts by agent key; nil or no entry for a key:
	// that profile's runs are not verified. Read-only once the scheduler runs.
	Acceptance map[string]*accept.Contract
	// Tokens mints and holds the runs' tokens (ADR-0047 decision 5); nil, or a source with no
	// keys, mints none.
	Tokens *runauth.Source
	// Usage reads the gateway's usage records by trace: the backstop (RunBackstop) and the
	// confirmation of a budget refusal. nil: neither.
	Usage UsageReader
	// Fleet is the fleet stop's switches (ADR-0047 decision 11): while stopped nothing is admitted
	// and every running run is cancelled; nil = no fleet stop.
	Fleet *fleetstop.Switch
	// Recall says which runs belong to an active incident recall (ADR-0047 decision 12); nil =
	// no recalls.
	Recall RecallSource
	// Grants is the MCP grants catalog. A profile with a grants block needs it: such a job fails
	// when it is nil. A profile with no grants block runs with the runner's own server set.
	Grants *grants.Catalog
	// Concurrency is a hard cap on the jobs running at once (at least 1), however admission passes
	// overlap.
	Concurrency int
	// UsageDir receives each session's usage report, in a directory per run (<dir>/<run id>/:
	// <run id>.json, then .aN for a later attempt and .legN for a later leg, summed per run), so a
	// runner can scope a session's write access to its own run's directory; empty: no usage
	// report is asked for.
	UsageDir string
	// TreeRoot, when set, turns on the findings check: a job that ends cleanly but wrote nothing
	// under its profile's findings prefix for its lane fails (handler-error).
	TreeRoot string
	// FindingsRecordOnly makes the findings check log what it would have failed and fail nothing.
	FindingsRecordOnly bool
	// GatewayTagPrefix prefixes the run id in the gateway tag (events.gateway_tag_prefix). The
	// outbox's event builder must be given the same prefix (OutboxEventBuilder).
	GatewayTagPrefix string
	// JobCeiling is the job deadline when the pool sets none (Pool.JobTimeout() == 0); 0 is
	// DefaultJobCeiling.
	JobCeiling time.Duration
	// OrphanGrace is how long an in-flight row may have no live executor before the orphan sweep
	// settles it: 0 is DefaultOrphanGrace, negative disables the sweep.
	OrphanGrace time.Duration
	// Log receives the scheduler's log lines; nil is log.Printf.
	Log func(format string, args ...any)
}

// RecallSource is the scheduler's view of package recall.
type RecallSource interface {
	// For is the recall a run of agentKey belongs to, the profile's part in it and whether it
	// is a drill.
	For(agentKey string) (name, part string, drill, ok bool)
	// Due says whether a queued job is held back for now, or ended unused with the reason end.
	Due(job *store.Job) (hold bool, end string)
	// Note records that runID was dispatched as a run of the recall name.
	Note(runID, name string)
}

// ErrInvalidConfig is wrapped by New.
var ErrInvalidConfig = errors.New("queue: invalid configuration")

// Scheduler is the run queue.
type Scheduler struct {
	cfg      Config
	profiles atomic.Pointer[profile.Registry]

	// admitMu is held by the one pass that is admitting: passes overlap (Run starts one per
	// interval, and a pass waits for its jobs), so a second pass that finds it held skips its
	// admission instead of reading a free-slot count the first is about to spend.
	admitMu sync.Mutex

	// stopMu orders a stop's cancels against a start (fleet.go).
	stopMu sync.Mutex

	mu      sync.Mutex
	running int
	// requeues counts, by run id, how often a job went back to the queue because every backend
	// it may use was down (requeueBackendDown); in memory, so a restart resets it.
	requeues map[string]int
	// execs holds each live executor's entry, by run id, from admission until its executor has
	// returned. An executor removes only its own entry (identity, not run id): a run requeued by a
	// drain keeps its run id, and a concurrent Tick can admit it again before the old executor's
	// cleanup runs.
	execs map[string]*runExec
	// waitCauses: run id -> why it was last left queued (slot, token_budget, exclusive,
	// backend_down), written to the row when it finishes.
	waitCauses map[string]string
	// orphanSince and orphanErrLogged are the orphan sweep's state (orphan.go).
	orphanSince     map[string]time.Time
	orphanErrLogged map[string]time.Time

	counters counters
	// backstop is the usage reader's state (budget.go).
	backstop backstop
	// noToken: the agent keys and reasons already told why runs lack a token.
	noToken sync.Map
	// slugWarned: agent keys already warned of (SetProfiles).
	slugWarned sync.Map
}

// runExec is one executor's entry in execs; its address identifies the executor.
type runExec struct {
	cancel context.CancelCauseFunc
	// byStop: the fleet stop cancelled this run.
	byStop atomic.Bool
	// watch is what the backstop judges the run by, set once by the executor; nil: nothing.
	watch atomic.Pointer[watched]
	// agent and pass are the run's agent key and whether it is a memory pass (excluded).
	agent string
	pass  bool
}

// New checks cfg and returns its scheduler.
func New(cfg Config) (*Scheduler, error) {
	switch {
	case cfg.Store == nil:
		return nil, fmt.Errorf("%w: no store", ErrInvalidConfig)
	case cfg.Pool == nil:
		return nil, fmt.Errorf("%w: no backend pool", ErrInvalidConfig)
	case cfg.Concurrency < 1:
		return nil, fmt.Errorf("%w: concurrency %d: want at least 1", ErrInvalidConfig, cfg.Concurrency)
	}
	if err := inference.ValidateGatewayTagPrefix(cfg.GatewayTagPrefix); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	cfg.Contracts = cloneContracts(cfg.Contracts)
	sch := &Scheduler{cfg: cfg, execs: map[string]*runExec{}}
	sch.SetProfiles(cfg.Profiles)
	if cfg.Reports != nil {
		cfg.Reports.live = sch.executing
	}
	return sch, nil
}

// cloneContracts copies c, keeping nil apart from empty.
func cloneContracts(c []string) []string {
	if c == nil {
		return nil
	}
	return append([]string{}, c...)
}

func (sch *Scheduler) logf(format string, args ...any) {
	if sch.cfg.Log != nil {
		sch.cfg.Log(format, args...)
		return
	}
	log.Printf(format, args...)
}

// SetProfiles swaps in a freshly loaded registry. A registry is never changed once loaded, so an
// executor sees the old one or the new one whole. nil leaves no profile: every job then fails. A
// profile whose agent key the event schemas' slug refuses (an "_", a leading digit) is warned of
// once per key: its runs publish no failed event, and their finished record names no profile.
func (sch *Scheduler) SetProfiles(reg *profile.Registry) {
	sch.profiles.Store(reg)
	if reg == nil {
		return
	}
	for _, p := range reg.All() {
		if isSlug(p.AgentKey, 64) {
			continue
		}
		if _, seen := sch.slugWarned.LoadOrStore(p.AgentKey, true); !seen {
			sch.logf("queue: agent key %q is no event slug: its runs publish no failed event, and their finished record names the profile %s", p.AgentKey, ProfileUnregistered)
		}
	}
}

// resolve is the job's profile in the current registry.
func (sch *Scheduler) resolve(agentKey string) (*profile.Profile, error) {
	reg := sch.profiles.Load()
	if reg == nil {
		return nil, profile.ErrProfileNotFound
	}
	return reg.Resolve(agentKey)
}

// LoadedRevision is the loaded profile's Revision and FileRevision, both "" for none.
func (sch *Scheduler) LoadedRevision(agentKey string) (revision, file string) {
	p, err := sch.resolve(agentKey)
	if err != nil {
		return "", ""
	}
	return p.Revision, p.FileRevision
}

// HasProfile reports whether agentKey resolves to a profile: the API's check that refuses an
// unknown agent key (404) before anything is stored.
func (sch *Scheduler) HasProfile(agentKey string) bool {
	_, err := sch.resolve(agentKey)
	return err == nil
}

// executing says runID's executor has not returned.
func (sch *Scheduler) executing(runID string) bool {
	sch.mu.Lock()
	defer sch.mu.Unlock()
	_, ok := sch.execs[runID]
	return ok
}

// CancelRun cancels the context of runID's live executor, which stops its session (the runner
// stops the whole process tree before Run returns). It reports whether one was live; a run with
// none (queued, finished) is no error: the API's cancel has already moved the row.
func (sch *Scheduler) CancelRun(runID string) bool {
	sch.mu.Lock()
	e, ok := sch.execs[runID]
	sch.mu.Unlock()
	if ok {
		e.cancel(nil)
	}
	return ok
}

// BackendEligibilityEntry is one profile's verdict on one backend.
type BackendEligibilityEntry struct {
	AgentKey string `json:"agent_key"`
	Eligible bool   `json:"eligible"`
	Reason   string `json:"reason,omitempty"`
}

// ErrBackendNotConfigured: no configured backend has the name asked about.
var ErrBackendNotConfigured = errors.New("no configured backend has that name")

// BackendEligibility says, for every loaded profile, whether its affinity admits backend and why
// not, sorted by agent key.
func (sch *Scheduler) BackendEligibility(backend string) ([]BackendEligibilityEntry, error) {
	reg := sch.profiles.Load()
	if reg == nil {
		return nil, ErrBackendNotConfigured
	}
	var out []BackendEligibilityEntry
	found := false
	for _, p := range reg.All() {
		f, ok, reason := sch.cfg.Pool.ExplainEligibility(backend, backends.AffinityOf(p.BackendAffinity))
		if !f {
			continue
		}
		found = true
		out = append(out, BackendEligibilityEntry{AgentKey: p.AgentKey, Eligible: ok, Reason: reason})
	}
	if !found {
		// With no profile loaded the name cannot be checked through one: an empty affinity asks.
		if f, _, _ := sch.cfg.Pool.ExplainEligibility(backend, backends.Affinity{}); !f {
			return nil, ErrBackendNotConfigured
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AgentKey < out[j].AgentKey })
	return out, nil
}

// testHookExecuted, when set, runs after a job's execute returns and before its executor leaves
// execs (the window a late cancel defers its finished record into). Tests only.
var testHookExecuted func(runID string)

// Tick runs one admission pass: the sweeps, then as many queued jobs as there are free slots,
// each executed in its own goroutine. It returns once every job it admitted has finished, on
// every path, the admission error's included. Run starts each Tick in its own goroutine, so a long
// job never holds up admission; only one pass admits at a time (a pass that finds another
// admitting skips its admission), and every admission re-checks the free slots under the lock, so
// Concurrency is a hard cap on running jobs.
//
// The queued list is read once per pass and ordered once (by effective priority, then submit
// order): the cost of a pass is linear in the queue, however many jobs are held in it.
func (sch *Scheduler) Tick(ctx context.Context) error { return sch.tick(ctx, ctx) }

// tick is Tick whose admissions stop once stop ends; the jobs it admits run under ctx.
func (sch *Scheduler) tick(stop, ctx context.Context) error {
	sch.sweepDeferredFinished()
	sch.sweepOrphanedRuns()
	sch.enforceStop()
	if !sch.admitMu.TryLock() {
		return nil
	}
	var wg sync.WaitGroup
	err := sch.admit(stop, ctx, &wg)
	sch.admitMu.Unlock()
	wg.Wait()
	return err
}

// free is how many more jobs may start now.
func (sch *Scheduler) free() int {
	sch.mu.Lock()
	defer sch.mu.Unlock()
	return sch.cfg.Concurrency - sch.running
}

// heldKey is what makes two queued jobs the same work: one submitter's same agent, task and lane.
// The task is compared by its digest (store.Job.TaskSHA256), so a pass never holds the queue's task
// texts. A row with no digest (queued before the store kept one) is its own key: it is never taken
// for a duplicate of another job.
type heldKey struct {
	agent, task, submitter, purpose string
	shadow, routine                 bool
}

func keyOf(j *store.Job) heldKey {
	task := "sha256:" + j.TaskSHA256
	if j.TaskSHA256 == "" {
		task = "run:" + j.RunID
	}
	return heldKey{agent: j.AgentKey, task: task, submitter: j.SubmittedBy, purpose: j.Purpose, shadow: j.Shadow, routine: j.Routine}
}

// admit is one pass's admission, under admitMu; each admitted job's goroutine is added to wg.
func (sch *Scheduler) admit(stop, ctx context.Context, wg *sync.WaitGroup) error {
	// Stopped: the queue is left as it is, its held duplicates and drains included.
	if sch.stopped() {
		return nil
	}
	full := sch.free() <= 0
	if !full {
		sch.reapStaleReservations()
	}
	queued, err := sch.cfg.Store.ListForAdmission(store.StateQueued)
	if err != nil {
		return fmt.Errorf("list queued: %w", err)
	}
	queued = sch.dueForRecall(queued)
	// One read of the queue a pass: the drains of queued exclusive jobs are refreshed from it even
	// when every slot is taken, so a drain cannot lapse and restart under sustained queue pressure.
	sch.refreshExclusiveDrains(queued)
	if full {
		return nil
	}
	sch.pruneWaitCauses(queued)
	now := time.Now().UTC()
	order := orderQueued(queued, now)
	// The newest queued job of each key, for superseding a held duplicate.
	newest := make(map[heldKey]time.Time, len(queued))
	for _, j := range queued {
		if k := keyOf(j); j.CreatedAt.After(newest[k]) {
			newest[k] = j.CreatedAt
		}
	}
	// A job left queued for capacity takes no slot: a job behind one full backend must not starve
	// another that has room. Each queued job is considered once.
	for _, job := range order {
		if sch.free() <= 0 || stop.Err() != nil {
			break
		}
		if sch.stopped() {
			break
		}
		err := sch.admitOne(ctx, wg, job, newest)
		if errors.Is(err, errFleetStopped) {
			break
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// admitOne admits job when there is room for it, its goroutine added to wg.
func (sch *Scheduler) admitOne(ctx context.Context, wg *sync.WaitGroup, job *store.Job, newest map[heldKey]time.Time) error {
	if !store.CanTransition(job.State, store.StateAdmitted) || sch.cfg.Pool.HoldsReservation(job.RunID) {
		return nil
	}
	// left queued before a backend is asked for: it holds none while it waits
	if sch.excluded(job) {
		return nil
	}
	prof, perr := sch.resolve(job.AgentKey)
	reserved, ok := "", true
	if perr == nil {
		reserved, ok = sch.reserve(ctx, job, prof)
	}
	if !ok {
		if sch.heldForHealth(prof) && newest[keyOf(job)].After(job.CreatedAt) {
			sch.unlessStopped(func() { sch.supersede(job) })
			return nil
		}
		sch.noteWaitCause(job.RunID, sch.waitCause(job, prof))
		return nil
	}
	// The fleet stop is checked again here, after the reservation's probes, which run outside its
	// lock: a stop never waits on a network. The row moves and the run is listed as live under it.
	var err error
	var jobCtx context.Context
	var cancel context.CancelCauseFunc
	var entry *runExec
	stopped := sch.unlessStopped(func() {
		if err = sch.cfg.Store.UpdateState(job.RunID, job.State, store.StateAdmitted); err != nil {
			return
		}
		sch.counters.admit()
		jobCtx, cancel = context.WithCancelCause(ctx)
		entry = &runExec{cancel: cancel, agent: job.AgentKey, pass: job.Purpose != ""}
		// The one place running grows, and only under admitMu: that, and the free() check above
		// under mu, is what makes Concurrency a hard cap. A second increment site would break it.
		sch.mu.Lock()
		sch.running++
		sch.execs[job.RunID] = entry
		sch.mu.Unlock()
	})
	if stopped {
		sch.release(reserved, job.RunID)
		return errFleetStopped
	}
	if err != nil {
		sch.release(reserved, job.RunID)
		return fmt.Errorf("admit %s: %w", job.RunID, err)
	}

	wg.Add(1)
	go func(j *store.Job, reserved string) {
		defer wg.Done()
		defer func() {
			sch.mu.Lock()
			sch.running--
			owned := sch.execs[j.RunID] == entry
			if owned {
				delete(sch.execs, j.RunID)
			}
			sch.mu.Unlock()
			cancel(nil)
			// A cancel that found this run live left its finished record to this executor;
			// once out of execs no later cancel can, so emit any that is pending. A
			// re-admitted executor owns the run now and emits on its own way out.
			if owned {
				sch.emitDeferredFinished(j.RunID)
			}
		}()
		defer func() {
			if recovered := recover(); recovered != nil {
				sch.failExecutorPanic(j.RunID, recovered)
			}
		}()
		sch.execute(jobCtx, j, reserved)
		if testHookExecuted != nil {
			testHookExecuted(j.RunID)
		}
	}(job, reserved)
	return nil
}

// excluded is one-at-a-time, both ways (ADR-0050 decision 2): a memory pass waits while a run of
// its agent key runs, and a run waits while its key's pass runs. A waiting pass holds back nothing:
// runs are admitted past it, so it starts when its key has no run live at a pass of admission, and
// stays queued as long as that never happens. Only an admission adds to execs, under admitMu.
func (sch *Scheduler) excluded(job *store.Job) bool {
	sch.mu.Lock()
	defer sch.mu.Unlock()
	for id, e := range sch.execs {
		if id != job.RunID && e.agent == job.AgentKey && (e.pass || job.Purpose != "") {
			return true
		}
	}
	return false
}

// refreshExclusiveDrains keeps a queued exclusive job's drain alive while all scheduler slots are
// occupied. ReserveExclusive cannot run until a slot opens, but its drain still has to be refreshed
// independently or it can lapse and restart forever under sustained queue pressure. It takes the
// pass's own read of the queue (admit), so a pass still reads the queue once.
func (sch *Scheduler) refreshExclusiveDrains(queued []*store.Job) {
	refresher, ok := sch.cfg.Pool.(interface{ RefreshExclusiveDrain(string) })
	if !ok {
		return
	}
	for _, job := range queued {
		prof, err := sch.resolve(job.AgentKey)
		// a job held back by excluded lets its drain lapse: it holds no backend while it waits
		if err == nil && prof.BackendAffinity.Exclusive && !sch.excluded(job) {
			refresher.RefreshExclusiveDrain(job.RunID)
		}
	}
}

// dueForRecall leaves out the queued recall runs whose recall is not known to be on, so they
// hold no slot and drain no backend, and ends the ones the waker gives up (recall.Waker.Due).
func (sch *Scheduler) dueForRecall(queued []*store.Job) []*store.Job {
	if sch.cfg.Recall == nil {
		return queued
	}
	due := queued[:0]
	for _, job := range queued {
		hold, end := sch.cfg.Recall.Due(job)
		switch {
		case end != "":
			sch.endUnused(job, end)
		case !hold:
			due = append(due, job)
		}
	}
	return due
}

// endUnused cancels a queued job that was never dispatched, its reason on the row first.
func (sch *Scheduler) endUnused(job *store.Job, reason string) {
	err := sch.cfg.Store.UpdateExecutionResult(job.RunID, false, 0, reason, "")
	if err == nil {
		err = sch.cfg.Store.UpdateState(job.RunID, store.StateQueued, store.StateCancelled)
	}
	if err != nil {
		sch.logf("queue: run=%s cannot be ended: %v", job.RunID, err)
		return
	}
	sch.takeWaitCause(job.RunID)
	sch.logf("queue: run=%s agent=%s cancelled, %s", job.RunID, job.AgentKey, reason)
}

// orderQueued is the queue in admission order at now: lowest effective priority first, then
// submit order (seq). Effective priority depends only on now within a pass, so one sort is it.
func orderQueued(queued []*store.Job, now time.Time) []*store.Job {
	type ranked struct {
		job *store.Job
		eff int
	}
	r := make([]ranked, len(queued))
	for i, j := range queued {
		r[i] = ranked{j, EffectivePriority(j.Priority, now.Sub(j.CreatedAt).Seconds())}
	}
	sort.Slice(r, func(a, b int) bool {
		if r[a].eff != r[b].eff {
			return r[a].eff < r[b].eff
		}
		return r[a].job.Seq < r[b].job.Seq
	})
	out := make([]*store.Job, len(r))
	for i := range r {
		out[i] = r[i].job
	}
	return out
}

// Run calls Tick every interval, each in its own goroutine, until ctx ends, and returns once every
// Tick (and so every job it admitted) has returned: the caller may close the store then.
func (sch *Scheduler) Run(ctx context.Context, interval time.Duration) {
	sch.RunAdmitting(ctx, ctx, interval)
}

// RunAdmitting is Run with admission and the jobs apart: it admits every interval until admit
// ends, and the jobs it admitted run under jobs, so a service stopping can refuse new work first
// and end the running jobs later. No job is admitted once admit has ended, by a pass already
// under way included. It returns once every pass, and so every job it admitted, has returned.
func (sch *Scheduler) RunAdmitting(admit, jobs context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var ticks sync.WaitGroup
	for {
		select {
		case <-admit.Done():
			// No more passes, but the fleet stop is enforced until the last job has ended: a
			// stop file made during a shutdown's drain still ends the sessions.
			ended := make(chan struct{})
			go func() { ticks.Wait(); close(ended) }()
			for {
				select {
				case <-ended:
					return
				case <-ticker.C:
					sch.enforceStop()
				}
			}
		case <-ticker.C:
			if admit.Err() != nil {
				continue
			}
			ticks.Add(1)
			go func() {
				defer ticks.Done()
				if err := sch.tick(admit, jobs); err != nil {
					sch.logf("queue: tick: %v", err)
				}
			}()
		}
	}
}

// reserve is the admission decision for one queued job: the backend reserved for it, or ok
// false to leave it queued. An exclusive job drains a backend and leases it once empty (called
// once per pass while queued); any other reserves a slot. When nothing it may use is up, a
// local-only job waits; any other job is admitted unreserved, and its chain runs only its cloud
// leg (the down backends are skipped, and a local attempt on a backend that came back meanwhile
// still takes a free slot at its max_concurrent or is skipped: backends.Policy.Call).
func (sch *Scheduler) reserve(ctx context.Context, job *store.Job, prof *profile.Profile) (string, bool) {
	affinity := backends.AffinityOf(prof.BackendAffinity)
	var backend string
	var ok bool
	if affinity.Exclusive {
		backend, ok = sch.cfg.Pool.ReserveExclusive(ctx, affinity, job.RunID)
	} else {
		backend, ok = sch.cfg.Pool.Reserve(ctx, affinity, job.RunID, job.AgentKey)
	}
	if ok {
		return backend, true
	}
	return "", !prof.LocalOnly && !sch.cfg.Pool.AnyHealthy(affinity)
}

// release returns runID's claim on backend; "" holds none.
func (sch *Scheduler) release(backend, runID string) {
	if backend != "" {
		sch.cfg.Pool.Release(backend, runID)
	}
}

// failExecutorPanic contains a panic to the affected job. Executor panics are not ordinary job
// errors, so keep their payload out of stored failure text and log only its type.
func (sch *Scheduler) failExecutorPanic(runID string, recovered any) {
	sch.logf("queue: run=%s executor panicked (%T); marking the job failed", runID, recovered)
	job, err := sch.cfg.Store.GetJob(runID)
	if err != nil || job == nil {
		return
	}
	for _, from := range []store.State{store.StateRunning, store.StateAdmitted} {
		if job.State != from {
			continue
		}
		if err := sch.cfg.Store.UpdateStateClass(runID, from, store.StateFailed, store.FailureHandlerError); err != nil {
			sch.logf("queue: run=%s cannot mark panic failure: %v", runID, err)
		}
		return
	}
}

// waitCause says why reserve just left job queued.
func (sch *Scheduler) waitCause(job *store.Job, prof *profile.Profile) string {
	if prof == nil {
		return ""
	}
	affinity := backends.AffinityOf(prof.BackendAffinity)
	switch {
	case affinity.Exclusive:
		return "exclusive"
	case !sch.cfg.Pool.AnyHealthy(affinity):
		return "backend_down"
	}
	return sch.cfg.Pool.LastRefusalCause(job.RunID)
}

// noteWaitCause remembers why runID was left queued (the last cause wins); takeWaitCause hands it
// to the row when the run finishes. In memory only: a restart loses it (the column stays NULL).
func (sch *Scheduler) noteWaitCause(runID, cause string) {
	if cause == "" {
		return
	}
	sch.mu.Lock()
	defer sch.mu.Unlock()
	if sch.waitCauses == nil {
		sch.waitCauses = map[string]string{}
	}
	sch.waitCauses[runID] = cause
}

func (sch *Scheduler) takeWaitCause(runID string) string {
	sch.mu.Lock()
	defer sch.mu.Unlock()
	c := sch.waitCauses[runID]
	delete(sch.waitCauses, runID)
	return c
}

// pruneWaitCauses drops the causes, and the backend-down requeue counts, of runs that are neither
// queued nor live (cancelled while queued, say), so neither map outgrows the queue.
func (sch *Scheduler) pruneWaitCauses(queued []*store.Job) {
	keep := make(map[string]bool, len(queued))
	for _, j := range queued {
		keep[j.RunID] = true
	}
	sch.mu.Lock()
	defer sch.mu.Unlock()
	for id := range sch.waitCauses {
		if _, live := sch.execs[id]; !live && !keep[id] {
			delete(sch.waitCauses, id)
		}
	}
	for id := range sch.requeues {
		if _, live := sch.execs[id]; !live && !keep[id] {
			delete(sch.requeues, id)
		}
	}
}

// heldForHealth reports whether a job of prof is held only because nothing it may use is up: a
// local-only profile during an outage.
func (sch *Scheduler) heldForHealth(prof *profile.Profile) bool {
	return prof != nil && prof.LocalOnly && !sch.cfg.Pool.AnyHealthy(backends.AffinityOf(prof.BackendAffinity))
}

// supersede cancels a local-only job held for a healthy backend when a newer queued job of the
// same submitter, agent, task and lane exists: an agent that keeps submitting on a timer during an
// outage would otherwise leave a stampede of identical runs for the backend's return. The newest
// run is the one worth doing; another submitter's job is never touched.
func (sch *Scheduler) supersede(job *store.Job) {
	if err := sch.cfg.Store.UpdateState(job.RunID, store.StateQueued, store.StateCancelled); err != nil {
		return
	}
	sch.takeWaitCause(job.RunID)
	sch.logf("queue: run=%s agent=%s held for a healthy backend, superseded by a newer identical run: cancelled", job.RunID, job.AgentKey)
}

// Counters are the scheduler's totals since it started (GET /metrics); a restart resets them, as
// it does a Prometheus counter.
type Counters struct {
	Admitted uint64
	// Finished counts the runs that reached each terminal state.
	Finished map[store.State]uint64
	// FailedByAgent counts the runs that ended failed, per agent key: the series an alert reads
	// to name the agent whose job failed, at the time it failed.
	FailedByAgent map[string]uint64
	// LastByAgent is, per agent key, how the agent's most recent job ended (failed or not) and
	// when: what an alert reads to tell a failure a later job answered from one nothing did.
	LastByAgent map[string]LastFinish
	// Attempts sums the attempt-chain runs of the finished jobs; Attempts minus the sum of
	// Finished is the retries.
	Attempts uint64
	// MemoryIndexLeftOut counts the dispatches whose memory index was left out, by agent and
	// class of the reason.
	MemoryIndexLeftOut map[MemoryLeftOut]uint64
	// RunPackLeftOut counts the dispatches that got no run pack, by agent and pack_notice.
	RunPackLeftOut map[PackLeftOut]uint64
}

// PackLeftOut keys Counters.RunPackLeftOut.
type PackLeftOut struct{ Agent, Reason string }

// MemoryLeftOut keys Counters.MemoryIndexLeftOut.
type MemoryLeftOut struct{ Agent, Reason string }

// LastFinish is how an agent's latest finished job ended: Failed for state failed, At when it
// was recorded.
type LastFinish struct {
	Failed bool
	At     time.Time
}

type counters struct {
	mu       sync.Mutex
	admitted uint64
	finished map[store.State]uint64
	failed   map[string]uint64
	last     map[string]LastFinish
	attempts uint64

	memoryLeftOut map[MemoryLeftOut]uint64
	packLeftOut   map[PackLeftOut]uint64
}

func (c *counters) packLeftOutOf(agent, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.packLeftOut == nil {
		c.packLeftOut = map[PackLeftOut]uint64{}
	}
	c.packLeftOut[PackLeftOut{agent, reason}]++
}

func (c *counters) memoryLeftOutOf(agent, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.memoryLeftOut == nil {
		c.memoryLeftOut = map[MemoryLeftOut]uint64{}
	}
	c.memoryLeftOut[MemoryLeftOut{agent, reason}]++
}

func (c *counters) admit() {
	c.mu.Lock()
	c.admitted++
	c.mu.Unlock()
}

// record counts one outcome; keepLast leaves the agent's latest outcome as it was (a run the
// fleet stop ended says nothing about the agent, and must not hide an earlier failure). agent ""
// (a memory pass) counts in the totals alone.
func (c *counters) record(agent string, s store.State, attempts int, keepLast bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.finished == nil {
		c.finished = map[store.State]uint64{}
	}
	c.finished[s]++
	if c.last == nil {
		c.last = map[string]LastFinish{}
	}
	if !keepLast && agent != "" {
		c.last[agent] = LastFinish{Failed: s == store.StateFailed, At: time.Now().UTC()}
	}
	if s == store.StateFailed && agent != "" {
		if c.failed == nil {
			c.failed = map[string]uint64{}
		}
		c.failed[agent]++
	}
	c.attempts += uint64(max(attempts, 0))
}

// Counters returns a snapshot of the totals.
func (sch *Scheduler) Counters() Counters {
	c := &sch.counters
	c.mu.Lock()
	defer c.mu.Unlock()
	out := Counters{Admitted: c.admitted, Attempts: c.attempts, Finished: make(map[store.State]uint64, len(c.finished)),
		FailedByAgent: make(map[string]uint64, len(c.failed)), LastByAgent: make(map[string]LastFinish, len(c.last))}
	for k, v := range c.last {
		out.LastByAgent[k] = v
	}
	out.MemoryIndexLeftOut = maps.Clone(c.memoryLeftOut)
	out.RunPackLeftOut = maps.Clone(c.packLeftOut)
	for k, v := range c.finished {
		out.Finished[k] = v
	}
	for k, v := range c.failed {
		out.FailedByAgent[k] = v
	}
	return out
}
