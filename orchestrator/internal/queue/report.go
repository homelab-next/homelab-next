// SPDX-License-Identifier: Apache-2.0

package queue

// The report of a finished run that had a pack (ADR-0068 decision 8): handled after the run
// counts, one at a time per profile, and never in the way of a job. Nothing here changes a job's
// state, its event or its capacity.

import (
	"context"
	"errors"
	"log"
	"maps"
	"sync"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runpack"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// ReportCatchUp is the most finished runs one catching up takes (ADR-0068: bounded per call).
const ReportCatchUp = 100

// ReportStore is what a Reporting needs of the store; *store.Store implements it.
type ReportStore interface {
	GetJob(runID string) (*store.Job, error)
	UpdateReport(runID, state, class string) error
	ReportsPending(limit int, failed bool) ([]string, error)
}

// ReportHelper is the view of package runpack's Reporter.
type ReportHelper interface {
	Copy(runID string) string
	Discard(runID string)
	Report(ctx context.Context, req runpack.ReportRequest, answer string) (state, class string, ok bool)
	RunRetire(ctx context.Context) error
}

// ReportCount keys run_report_total.
type ReportCount struct{ Agent, State, Class string }

// ReportCounters are the totals since the controller started.
type ReportCounters struct {
	Reports      map[ReportCount]int
	RetireFailed int
}

// Reporting hands finished runs to the report helper: per profile one after another, on its own
// goroutine.
type Reporting struct {
	store  ReportStore
	helper ReportHelper
	logf   func(format string, args ...any)
	// live says a run's executor has not returned: it calls Finished itself then. Set by New,
	// before anything runs.
	live func(runID string) bool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu      sync.Mutex
	queues  map[string][]string // agent key -> run ids waiting; present = a worker runs
	waiting map[string]bool     // run ids queued or being handled
	stopped bool
	counts  ReportCounters
}

// NewReporting returns a Reporting; logf nil is log.Printf.
func NewReporting(st ReportStore, helper ReportHelper, logf func(string, ...any)) *Reporting {
	if logf == nil {
		logf = log.Printf
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Reporting{
		store: st, helper: helper, logf: logf, ctx: ctx, cancel: cancel,
		queues: map[string][]string{}, waiting: map[string]bool{},
		counts: ReportCounters{Reports: map[ReportCount]int{}},
	}
}

// Copy is where a run's report.json is to be copied, "" for nowhere.
func (r *Reporting) Copy(runID string) string { return r.helper.Copy(runID) }

// Finished is called once a run's final state is written, its capacity released and its event
// out. It only queues: the caller never waits for the helper.
func (r *Reporting) Finished(runID string) {
	job, err := r.store.GetJob(runID)
	if err != nil {
		r.logf("queue: run=%s report: cannot read the job, it is taken at the next catching up: %v", runID, err)
		return
	}
	if !terminal(job.State) {
		return
	}
	if job.PackID == "" {
		r.helper.Discard(runID)
		// the profile asked for a pack and the run had none
		if job.PackNotice != "" && job.ReportState == "" {
			r.record(job, runpack.ReportNotApplied, runpack.ReportNoPack)
		}
		return
	}
	r.enqueue(job.AgentKey, runID)
}

// CatchUp queues the finished runs whose report is still to be handled, a failed one included, at
// most ReportCatchUp, and returns how many it queued. It is what a start does.
func (r *Reporting) CatchUp() (int, error) { return r.catchUp(true) }

// RunCatchUp queues, every interval until ctx ends, the finished runs that have no report state:
// those that ended outside an executor (an orphan, a requeued run cancelled while it waited) and
// so never reached Finished. A failed one waits for the next start.
func (r *Reporting) RunCatchUp(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, err := r.catchUp(false); err != nil {
			r.logf("queue: run reports: %v", err)
		}
	}
}

func (r *Reporting) catchUp(failed bool) (int, error) {
	ids, err := r.store.ReportsPending(ReportCatchUp, failed)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		if r.live != nil && r.live(id) {
			continue
		}
		job, err := r.store.GetJob(id)
		if err != nil {
			return n, err
		}
		if r.enqueue(job.AgentKey, id) {
			n++
		}
	}
	return n, nil
}

// Wait waits for everything queued to be handled.
func (r *Reporting) Wait() { r.wg.Wait() }

// Stop ends the calls under way and waits: what has no outcome is caught up at the next start.
func (r *Reporting) Stop() {
	r.mu.Lock()
	r.stopped = true
	r.mu.Unlock()
	r.cancel()
	r.wg.Wait()
}

func (r *Reporting) enqueue(agent, runID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped || r.waiting[runID] {
		return false
	}
	r.waiting[runID] = true
	q, running := r.queues[agent]
	r.queues[agent] = append(q, runID)
	if !running {
		r.wg.Add(1)
		go r.work(agent)
	}
	return true
}

func (r *Reporting) work(agent string) {
	defer r.wg.Done()
	for {
		r.mu.Lock()
		q := r.queues[agent]
		if len(q) == 0 || r.stopped {
			delete(r.queues, agent)
			r.mu.Unlock()
			return
		}
		runID := q[0]
		r.queues[agent] = q[1:]
		r.mu.Unlock()
		r.handle(runID)
		r.mu.Lock()
		delete(r.waiting, runID)
		r.mu.Unlock()
	}
}

func (r *Reporting) handle(runID string) {
	job, err := r.store.GetJob(runID)
	if err != nil {
		r.logf("queue: run=%s report: cannot read the job: %v", runID, err)
		return
	}
	done := job.ReportState != "" && job.ReportState != runpack.ReportError
	if done || job.ReportClass == runpack.ReportNoRecord || !terminal(job.State) || job.PackID == "" {
		return
	}
	finished := time.Time{}
	if job.FinishedAt != nil {
		finished = *job.FinishedAt
	}
	req := runpack.ReportRequest{
		RunID: job.RunID, State: string(job.State), FinishedAt: finished.UTC().Format(time.RFC3339Nano),
		PackID: job.PackID,
	}
	if job.PromptSHA256 != "" {
		req.PromptSHA256 = "sha256:" + job.PromptSHA256
	}
	state, class, ok := r.helper.Report(r.ctx, req, job.ResponseBody)
	if ok {
		r.record(job, state, class)
	}
}

func (r *Reporting) record(job *store.Job, state, class string) {
	if err := r.store.UpdateReport(job.RunID, state, class); err != nil {
		r.logf("queue: run=%s cannot record the report's outcome: %v", job.RunID, err)
		return
	}
	r.mu.Lock()
	r.counts.Reports[ReportCount{job.AgentKey, state, class}]++
	r.mu.Unlock()
	r.logf("queue: run=%s agent=%s report_state=%s report_class=%s", job.RunID, job.AgentKey, state, class)
}

// RunRetire runs the retention command at once and then every interval, until ctx ends
// (ADR-0068 decision 10). A failure is a log line and a count.
func (r *Reporting) RunRetire(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := r.helper.RunRetire(ctx); err != nil && !errors.Is(ctx.Err(), context.Canceled) {
			r.mu.Lock()
			r.counts.RetireFailed++
			r.mu.Unlock()
			r.logf("queue: the run records' retention failed: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Counters is a copy of the totals.
func (r *Reporting) Counters() ReportCounters {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.counts
	c.Reports = maps.Clone(c.Reports)
	return c
}

func terminal(s store.State) bool {
	return s == store.StateDone || s == store.StateFailed || s == store.StateBudgetKilled || s == store.StateCancelled
}

// ReportCounters are the report totals; false when this scheduler handles no reports.
func (sch *Scheduler) ReportCounters() (ReportCounters, bool) {
	if sch.cfg.Reports == nil {
		return ReportCounters{}, false
	}
	return sch.cfg.Reports.Counters(), true
}
