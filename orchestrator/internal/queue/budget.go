// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/backends"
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
// with a max_runtime_s, its own or its budgets', what is left of it. store records the budgeted end on the row; it is
// called as a session starts, so a run that did no work starts a new one at its next admission
// and every later admission keeps the first session's. A stored end further off than a whole
// budget (a clock set back) is cut to one.
func (sch *Scheduler) runLimit(job *store.Job, prof *profile.Profile) (limit time.Duration, started func()) {
	limit = sch.jobDeadline()
	runtime, bounded := prof.RuntimeBound()
	if !bounded {
		return limit, nil
	}
	now := time.Now()
	end := now.Add(runtime)
	if job.Deadline != nil && job.Deadline.Before(end) {
		end = *job.Deadline
	}
	runID := job.RunID
	return min(limit, end.Sub(now)), sync.OnceFunc(func() {
		if err := sch.cfg.Store.SetDeadline(runID, end); err != nil {
			sch.logf("queue: run=%s cannot record its deadline: %v", runID, err)
		}
	})
}

// issue mints the run's tokens, which expire with ctx's deadline, names them on the session and
// sets up what the backstop watches. The returned func forgets the tokens.
func (sch *Scheduler) issue(ctx context.Context, d *dispatch) func() {
	job, p := d.job, d.prof
	if job.TraceID == "" || p.Budgets == nil {
		sch.noTokenNotice(p, job.TraceID, "no run token: its profile has no budgets")
		return func() {}
	}
	sch.mu.Lock()
	e := sch.execs[job.RunID]
	sch.mu.Unlock()
	if e != nil {
		e.watch.Store(&watched{runID: job.RunID, traceID: job.TraceID, tag: d.session.GatewayTag, alias: p.GatewayKeyAlias,
			since: job.CreatedAt, budgets: spendBudgets(p.Budgets)})
	}
	if !sch.cfg.Tokens.Enabled() {
		return func() {}
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		sch.noTokenNotice(p, job.TraceID, "no run token: the run has no deadline")
		return func() {}
	}
	if sch.cfg.Tokens.Gateway() && p.GatewayKeyAlias == "" {
		// the broker's needs no alias and is still issued
		sch.noTokenNotice(p, job.TraceID, "no run token for the gateway: its profile has no gateway_key_alias")
	}
	names, release, err := sch.cfg.Tokens.Issue(runauth.Run{
		RunID: job.RunID, TraceID: job.TraceID, AgentKey: p.AgentKey, KeyAlias: p.GatewayKeyAlias, Budgets: p.Budgets.Token(),
		NoBroker: d.purpose != "",
	}, time.Now(), deadline)
	if err != nil {
		// a token error carries a code, never a claim or a key
		sch.logf("queue: run=%s agent=%s gets no run token: %v", job.RunID, p.AgentKey, err)
		return release
	}
	d.session.RunTokens = names
	return release
}

// noTokenNotice says once per agent and reason which token its runs lack, and why, while tokens are on.
func (sch *Scheduler) noTokenNotice(p *profile.Profile, traceID, what string) {
	if !sch.cfg.Tokens.Enabled() || traceID == "" {
		return
	}
	if _, seen := sch.noToken.LoadOrStore(p.AgentKey+" "+what, true); !seen {
		sch.logf("queue: agent=%s gets %s", p.AgentKey, what)
	}
}

func spendBudgets(b *profile.Budgets) runspend.Budgets {
	return runspend.Budgets{InputTokens: b.MaxInputTokens, OutputTokens: b.MaxOutputTokens,
		CostUSD: b.MaxCostUSD, ToolCalls: b.MaxToolCalls, WrapUpCalls: b.WrapUpCalls}
}

// refusedCheck is the pool's check of a failed session against the gateway's records; nil
// without a reader or a trace.
func (sch *Scheduler) refusedCheck(d *dispatch) func(context.Context) bool {
	if sch.cfg.Usage == nil || d.job.TraceID == "" {
		return nil
	}
	w := &watched{traceID: d.job.TraceID, tag: d.session.GatewayTag, alias: d.prof.GatewayKeyAlias, since: d.job.CreatedAt}
	return func(ctx context.Context) bool {
		s, err := sch.spend(ctx, w)
		if ctx.Err() == nil {
			sch.noteReads(err)
		}
		return err == nil && s.Refused
	}
}

// watched is one running run as the backstop judges it.
type watched struct {
	runID, traceID, tag string
	alias               string // the profile's gateway key alias: whose unverified records count
	since               time.Time
	budgets             runspend.Budgets
}

// backstop is the reader's state: whether its last read failed, how many have, whether the
// last finished run that had done model work was found in the records, when a part of the usage
// was last not seen, and the gateway's last count of dropped records.
type backstop struct {
	mu                sync.Mutex
	unreadable, blind bool
	errors            uint64
	gap               time.Time
	dropped           uint64
}

// dropReporter is a UsageReader that can say how many records its gateway dropped.
type dropReporter interface {
	Dropped(ctx context.Context) (uint64, error)
}

// checkDropped marks a gap when the gateway's count of dropped records has moved. What it had
// dropped before the first read of it counts too: nothing says whose records those were.
func (sch *Scheduler) checkDropped(ctx context.Context) {
	r, ok := sch.cfg.Usage.(dropReporter)
	if !ok {
		return
	}
	n, err := r.Dropped(ctx)
	if ctx.Err() != nil {
		return
	}
	sch.backstop.mu.Lock()
	was := sch.backstop.dropped
	if err == nil {
		sch.backstop.dropped = n
	}
	moved := err == nil && n != was && n != 0
	if moved || err != nil {
		sch.backstop.gap = time.Now()
	}
	sch.backstop.mu.Unlock()
	if moved {
		sch.logf("queue: budget backstop: the gateway has dropped %d usage records: a run's recorded spend may be short", n)
	}
}

// UsageGap is when some run's usage was last not seen since the controller started: a read that
// failed, records the gateway dropped, or a run that did model work and was in none. Zero: never.
func (sch *Scheduler) UsageGap() time.Time {
	sch.backstop.mu.Lock()
	defer sch.backstop.mu.Unlock()
	return sch.backstop.gap
}

func (sch *Scheduler) spend(ctx context.Context, w *watched) (runspend.Spend, error) {
	records, err := sch.cfg.Usage.Records(ctx, w.tag, w.since.Add(-usageMargin), time.Now().Add(usageMargin))
	if err != nil {
		return runspend.Spend{}, err
	}
	return runspend.Sum(records, w.traceID, w.tag, w.alias), nil
}

// noteReads records how a round of reads went: err is one failure of it, nil when all worked. A
// change either way is said once.
func (sch *Scheduler) noteReads(err error) {
	sch.backstop.mu.Lock()
	was := sch.backstop.unreadable
	sch.backstop.unreadable = err != nil
	if err != nil {
		sch.backstop.errors++
		sch.backstop.gap = time.Now()
	}
	sch.backstop.mu.Unlock()
	switch {
	case err != nil && !was:
		sch.logf("queue: budget backstop: the gateway's usage records cannot be read, so a run whose records are not read is not cancelled for its spend: %v", err)
	case err == nil && was:
		sch.logf("queue: budget backstop: the gateway's usage records are readable again")
	}
}

// checkCovered reads the records of a budgeted run that finished having done model work: none
// found means the backstop sees nothing of such a run, and it must not read as working.
func (sch *Scheduler) checkCovered(e *runExec, res *backends.Result) {
	if sch.cfg.Usage == nil || e == nil || !modelWork(res) {
		return
	}
	w := e.watch.Load()
	if w == nil {
		return
	}
	s, err := sch.spend(context.Background(), w)
	sch.noteReads(err)
	if err != nil {
		return
	}
	sch.backstop.mu.Lock()
	was := sch.backstop.blind
	sch.backstop.blind = s.Records == 0
	if s.Records == 0 {
		sch.backstop.gap = time.Now()
	}
	sch.backstop.mu.Unlock()
	if s.Records == 0 && !was {
		sch.logf("queue: budget backstop: run=%s did model work and the gateway has no record of it with its verified trace or its profile's key alias: its spend is not watched", w.runID)
	}
}

// modelWork reports whether the sessions say they called a model.
func modelWork(res *backends.Result) bool {
	for _, k := range []string{"api_calls", "input_tokens", "output_tokens"} {
		switch v := res.Usage[k].(type) {
		case int:
			if v > 0 {
				return true
			}
		case int64:
			if v > 0 {
				return true
			}
		case float64:
			if v > 0 {
				return true
			}
		case json.Number:
			if n, err := v.Int64(); err == nil && n > 0 {
				return true
			}
		}
	}
	return false
}

// UsageReads is whether there is a reader, whether it works (its last reads did, and the last
// run that did model work was in the records) and how many reads failed.
func (sch *Scheduler) UsageReads() (configured, readable bool, errs uint64) {
	sch.backstop.mu.Lock()
	defer sch.backstop.mu.Unlock()
	return sch.cfg.Usage != nil, !sch.backstop.unreadable && !sch.backstop.blind, sch.backstop.errors
}

// CheckSpend is one pass of the backstop: every running run with budgets and a trace is read and
// one past a budget is cancelled; it ends failed, class budget. A read that fails leaves its run
// alone; the pass ends early only when the gateway cannot be reached.
func (sch *Scheduler) CheckSpend(ctx context.Context) {
	if sch.cfg.Usage == nil {
		return
	}
	sch.checkDropped(ctx)
	sch.mu.Lock()
	runs := map[*runExec]*watched{}
	for _, e := range sch.execs {
		if w := e.watch.Load(); w != nil {
			runs[e] = w
		}
	}
	sch.mu.Unlock()
	if len(runs) == 0 {
		return
	}
	order := make([]*runExec, 0, len(runs))
	for e := range runs {
		order = append(order, e)
	}
	sort.Slice(order, func(i, j int) bool { return runs[order[i]].runID < runs[order[j]].runID })
	var failed error
	for _, e := range order {
		w := runs[e]
		s, err := sch.spend(ctx, w)
		if ctx.Err() != nil {
			return // a shutdown: not the gateway's fault
		}
		if err != nil {
			failed = err
			if errors.Is(err, runspend.ErrUnreachable) {
				break // the next pass asks again
			}
			continue
		}
		if dim := s.Over(w.budgets); dim != "" {
			sch.logf("queue: budget backstop: run=%s is past its %s budget: cancelling it", w.runID, dim)
			e.cancel(overBudget(dim))
		}
	}
	sch.noteReads(failed)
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
