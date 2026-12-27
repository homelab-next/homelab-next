// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"crypto/rand"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runauth"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runspend"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
	"github.com/homelab-next/homelab-next/orchestrator/internal/trace"
)

// A run's trace, tokens and budgets (ADR-0047 decisions 1, 5, 7 and 8).

// UsageReader reads the gateway's usage records tagged tag; *runspend.Client implements it.
type UsageReader interface {
	Records(ctx context.Context, tag string, since, until time.Time) ([]runspend.Record, error)
}

// usageMargin widens a read of the records past the gateway's clock differing from this one's.
const usageMargin = time.Hour

// overBudget is the cancel cause of a run the backstop ended; it names the budget.
type overBudget string

func (o overBudget) Error() string { return "queue: the run is past its " + string(o) + " budget" }

func overBudgetOf(ctx context.Context) string {
	var o overBudget
	if errors.As(context.Cause(ctx), &o) {
		return string(o)
	}
	return ""
}

// traceparent is a fresh span of the run's trace, "" for a run with none (one from before the
// column).
func traceparent(traceID string) string {
	span, err := trace.NewSpanID(rand.Reader)
	if traceID == "" || err != nil {
		return ""
	}
	v, err := trace.MakeTraceparent(traceID, span, 1)
	if err != nil {
		return ""
	}
	return v
}

// sessionBudgets are the profile's budgets as the seam carries them.
func sessionBudgets(p *profile.Profile) runner.Budgets {
	b := p.Budgets
	if b == nil {
		return runner.Budgets{}
	}
	out := runner.Budgets{InputTokens: b.MaxInputTokens, OutputTokens: b.MaxOutputTokens}
	if b.MaxToolCalls != nil {
		out.ToolCalls = *b.MaxToolCalls
	}
	if b.MaxCostUSD != nil {
		out.CostUSD = *b.MaxCostUSD
	}
	return out
}

// runLimit is how long this admission's attempts may take: the job deadline, and for a profile
// with budgets what is left of max_runtime_s. The budgeted end is stored on the row, so a run
// that went back to the queue between attempts gets no new one; one that did no work (no attempt
// counted) does. A stored end further off than a whole budget (a clock set back) is cut to one.
func (sch *Scheduler) runLimit(job *store.Job, prof *profile.Profile) time.Duration {
	limit := sch.jobDeadline()
	if prof.Budgets == nil {
		return limit
	}
	now := time.Now()
	runtime := time.Duration(prof.Budgets.MaxRuntimeS) * time.Second
	end := now.Add(runtime)
	if job.Attempts > 0 && job.Deadline != nil && job.Deadline.Before(end) {
		end = *job.Deadline
	} else if err := sch.cfg.Store.SetDeadline(job.RunID, end); err != nil {
		sch.logf("queue: run=%s cannot record its deadline: %v", job.RunID, err)
	}
	return min(limit, end.Sub(now))
}

// issue mints the run's tokens, which expire with ctx's deadline, names them on the session and
// sets up what the backstop watches. The returned func forgets the tokens.
func (sch *Scheduler) issue(ctx context.Context, d *dispatch) func() {
	job, p := d.job, d.prof
	if job.TraceID == "" || p.Budgets == nil {
		sch.noTokenNotice(p, job.TraceID)
		return func() {}
	}
	sch.mu.Lock()
	e := sch.execs[job.RunID]
	sch.mu.Unlock()
	if e != nil {
		e.watch.Store(&watched{runID: job.RunID, traceID: job.TraceID, tag: d.session.GatewayTag,
			since: job.CreatedAt, budgets: spendBudgets(p.Budgets)})
	}
	if !sch.cfg.Tokens.Enabled() {
		return func() {}
	}
	deadline, ok := ctx.Deadline()
	if !ok || p.GatewayKeyAlias == "" {
		sch.noTokenNotice(p, job.TraceID)
		return func() {}
	}
	names, release, err := sch.cfg.Tokens.Issue(runauth.Run{
		RunID: job.RunID, TraceID: job.TraceID, AgentKey: p.AgentKey, KeyAlias: p.GatewayKeyAlias, Budgets: p.Budgets.Token(),
	}, time.Now(), deadline)
	if err != nil {
		// a token error carries a code, never a claim or a key
		sch.logf("queue: run=%s agent=%s gets no run token: %v", job.RunID, p.AgentKey, err)
		return release
	}
	d.session.RunTokens = names
	return release
}

// noTokenNotice says once per agent why its runs get no token while tokens are on.
func (sch *Scheduler) noTokenNotice(p *profile.Profile, traceID string) {
	if !sch.cfg.Tokens.Enabled() || traceID == "" {
		return
	}
	if _, seen := sch.noToken.LoadOrStore(p.AgentKey, true); !seen {
		sch.logf("queue: agent=%s gets no run token: its profile has no budgets or no gateway_key_alias", p.AgentKey)
	}
}

func spendBudgets(b *profile.Budgets) runspend.Budgets {
	return runspend.Budgets{InputTokens: b.MaxInputTokens, OutputTokens: b.MaxOutputTokens,
		CostUSD: b.MaxCostUSD, ToolCalls: b.MaxToolCalls}
}

// refusedCheck is the pool's check of a failed session against the gateway's records; nil
// without a reader or a trace.
func (sch *Scheduler) refusedCheck(d *dispatch) func(context.Context) bool {
	if sch.cfg.Usage == nil || d.job.TraceID == "" {
		return nil
	}
	return func(ctx context.Context) bool {
		s, ok := sch.spend(ctx, &watched{traceID: d.job.TraceID, tag: d.session.GatewayTag, since: d.job.CreatedAt})
		return ok && s.Refused
	}
}

// watched is one running run as the backstop judges it.
type watched struct {
	runID, traceID, tag string
	since               time.Time
	budgets             runspend.Budgets
}

// backstop is the reader's state: whether its last read failed, and how many have.
type backstop struct {
	mu         sync.Mutex
	unreadable bool
	errors     uint64
}

// spend reads one run's spend; false when the gateway could not be read, which is said once
// until a read works again.
func (sch *Scheduler) spend(ctx context.Context, w *watched) (runspend.Spend, bool) {
	records, err := sch.cfg.Usage.Records(ctx, w.tag, w.since.Add(-usageMargin), time.Now().Add(usageMargin))
	if err != nil && ctx.Err() != nil {
		return runspend.Spend{}, false // the run ended: not the gateway's fault
	}
	sch.backstop.mu.Lock()
	was := sch.backstop.unreadable
	sch.backstop.unreadable = err != nil
	if err != nil {
		sch.backstop.errors++
	}
	sch.backstop.mu.Unlock()
	switch {
	case err != nil:
		if !was {
			sch.logf("queue: budget backstop: the gateway's usage records cannot be read, so no run is cancelled for its spend: %v", err)
		}
		return runspend.Spend{}, false
	case was:
		sch.logf("queue: budget backstop: the gateway's usage records are readable again")
	}
	return runspend.Sum(records, w.traceID), true
}

// UsageReads is whether there is a reader, whether its last read worked and how many failed.
func (sch *Scheduler) UsageReads() (configured, readable bool, errs uint64) {
	sch.backstop.mu.Lock()
	defer sch.backstop.mu.Unlock()
	return sch.cfg.Usage != nil, !sch.backstop.unreadable, sch.backstop.errors
}

// CheckSpend is one pass of the backstop: every running run with budgets and a trace is read and
// one past a budget is cancelled; it ends failed, class budget.
func (sch *Scheduler) CheckSpend(ctx context.Context) {
	if sch.cfg.Usage == nil {
		return
	}
	sch.mu.Lock()
	runs := map[*runExec]*watched{}
	for _, e := range sch.execs {
		if w := e.watch.Load(); w != nil {
			runs[e] = w
		}
	}
	sch.mu.Unlock()
	order := make([]*runExec, 0, len(runs))
	for e := range runs {
		order = append(order, e)
	}
	sort.Slice(order, func(i, j int) bool { return runs[order[i]].runID < runs[order[j]].runID })
	for _, e := range order {
		w := runs[e]
		s, ok := sch.spend(ctx, w)
		if !ok {
			return // the next pass asks again
		}
		if dim := s.Over(w.budgets); dim != "" {
			sch.logf("queue: budget backstop: run=%s is past its %s budget: cancelling it", w.runID, dim)
			e.cancel(overBudget(dim))
		}
	}
}

// RunBackstop runs CheckSpend every interval until ctx ends; a nil reader returns at once.
func (sch *Scheduler) RunBackstop(ctx context.Context, interval time.Duration) {
	if sch.cfg.Usage == nil {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sch.CheckSpend(ctx)
		}
	}
}
