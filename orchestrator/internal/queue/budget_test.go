// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/backends"
	"github.com/homelab-next/homelab-next/orchestrator/internal/config"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runauth"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner/runnertest"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runspend"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
	"github.com/homelab-next/homelab-next/orchestrator/internal/trace"
)

const budgeted = "budgets: {max_input_tokens: 1000, max_output_tokens: 500, max_runtime_s: 600, max_tool_calls: 10, " +
	"max_cost_usd: 1.5, wrap_up_tools: [finding.file], wrap_up_calls: 2}\ngateway_key_alias: watcher\nmax_attempts: 3\n"

const testKey = "an example run token key, 32 bytes or more"

func tokenSource(t *testing.T) *runauth.Source {
	t.Helper()
	keys, err := runauth.Load(&config.RunTokens{Gateway: &config.TokenKeys{SigningKid: "k2", Keys: map[string]config.SecretRef{
		"k1": {Env: "OLD"}, "k2": {Env: "NEW"}}}}, func(name string) (string, bool) { return name + " " + testKey, true })
	if err != nil {
		t.Fatal(err)
	}
	s := runauth.NewSource()
	s.SetKeys(keys)
	return s
}

// seen is what each session was given: its trace id and its token's value.
type seen struct {
	mu             sync.Mutex
	traces, tokens []string
}

func (s *seen) step(src *runauth.Source, then runnertest.Step) runnertest.Step {
	return func(ctx context.Context, sess runner.Session) (*runner.Result, error) {
		parent, _ := trace.ParseTraceparent(sess.Trace)
		var token []byte
		if src != nil && len(sess.RunTokens) == 1 {
			token, _ = src.RunToken(sess.RunID, sess.RunTokens[0])
		}
		s.mu.Lock()
		s.traces = append(s.traces, parent.TraceID)
		s.tokens = append(s.tokens, string(token))
		s.mu.Unlock()
		return then(ctx, sess)
	}
}

func TestEveryAttemptAndTheCloudLegShareTheTraceAndTheToken(t *testing.T) {
	src := tokenSource(t)
	var got seen
	run := runnertest.New(got.step(src, runnertest.Fail(runner.BackendFault, "down")))
	r := newRig(t, rigOptions{runner: run, cloud: "home-cloud", profiles: map[string]string{defaultProfile: budgeted},
		tweak: func(c *Config) { c.Tokens = src }})
	j := r.submit("run-1", defaultProfile)
	start := time.Now()
	r.tick()
	if len(j.TraceID) != 32 || len(got.traces) < 6 {
		t.Fatalf("trace %q, sessions %d", j.TraceID, len(got.traces))
	}
	for i := range got.traces {
		if got.traces[i] != j.TraceID || got.tokens[i] != got.tokens[0] || got.tokens[i] == "" {
			t.Fatalf("session %d: trace %q, token %d chars", i, got.traces[i], len(got.tokens[i]))
		}
	}
	verify := func(kid, env string) (trace.Claims, error) {
		key, err := trace.NewKey([]byte(env + " " + testKey))
		if err != nil {
			t.Fatal(err)
		}
		return trace.VerifyRunToken(got.tokens[0], trace.Verification{Keys: map[string]trace.Key{kid: key},
			Audience: trace.AudienceGateway, Now: time.Now(), TraceID: j.TraceID, KeyAlias: "watcher"})
	}
	claims, err := verify("k2", "NEW")
	if err != nil {
		t.Fatal(err)
	}
	b := claims.Budgets
	if claims.RunID != "run-1" || claims.Profile != "profile:watcher" || b.MaxInputTokens != 1000 || b.MaxToolCalls != 10 ||
		*b.MaxCost != 1_500_000 || *b.WrapUpCalls != 2 || len(b.WrapUpTools) != 1 || b.MaxRuntimeS != 600 {
		t.Fatalf("claims: %+v %+v", claims.RunID, b.MaxInputTokens)
	}
	if exp := time.Unix(claims.Expires, 0); exp.Before(start.Add(659*time.Second)) || exp.After(start.Add(665*time.Second)) {
		t.Fatalf("exp is %s after the start, want the runtime and the grace", exp.Sub(start))
	}
	// the token is nowhere a row or a log keeps it, and is forgotten with the run
	for _, line := range r.log.all() {
		if strings.Contains(line, got.tokens[0]) {
			t.Fatal("the token is in the log")
		}
	}
	if _, err := src.RunToken("run-1", runner.RunTokenGateway); err == nil {
		t.Fatal("the token is held after the run")
	}
}

func TestWithoutKeysNoSessionNamesATokenAndAnEchoedOneIsNotStored(t *testing.T) {
	run := runnertest.New()
	r := newRig(t, rigOptions{runner: run, profiles: map[string]string{defaultProfile: budgeted}})
	r.submit("run-1", defaultProfile)
	r.tick()
	s := run.Sessions()[0]
	if s.RunTokens != nil || s.Trace == "" || s.Budgets.InputTokens != 1000 {
		t.Fatalf("session: %v %q %+v", s.RunTokens, s.Trace, s.Budgets)
	}

	src := tokenSource(t)
	var token string
	echo := runnertest.New(func(_ context.Context, sess runner.Session) (*runner.Result, error) {
		v, err := src.RunToken(sess.RunID, sess.RunTokens[0])
		if err != nil {
			return nil, err
		}
		token = string(v)
		return &runner.Result{Response: "my token is " + token, SessionID: token, Usage: map[string]any{"model": token}}, nil
	})
	r = newRig(t, rigOptions{runner: echo, profiles: map[string]string{defaultProfile: budgeted},
		tweak: func(c *Config) { c.Tokens = src }})
	r.submit("run-2", defaultProfile)
	r.tick()
	j := r.job("run-2")
	raw, err := json.Marshal(j)
	if err != nil || token == "" || j.State != store.StateDone || strings.Contains(string(raw), token) {
		t.Fatalf("state %s, the row holds the token: %v", j.State, strings.Contains(string(raw), token))
	}
}

func TestMaxRuntimeIsOneDeadlineForAllAttemptsAndFreesTheSlot(t *testing.T) {
	release := make(chan struct{})
	run := runnertest.New(runnertest.Block(release, "late", nil))
	r := newRig(t, rigOptions{runner: run, profiles: map[string]string{defaultProfile: strings.Replace(budgeted, "max_runtime_s: 600", "max_runtime_s: 1", 1)}})
	r.submit("run-1", defaultProfile)
	start := time.Now()
	r.tick()
	j := r.job("run-1")
	if j.State != store.StateFailed || j.FailureClass != store.FailureDeadline || j.Deadline == nil || j.BudgetExhausted != "" {
		t.Fatalf("%s %s", j.State, j.FailureClass)
	}
	if time.Since(start) > 10*time.Second || len(run.Sessions()) != 1 {
		t.Fatalf("%s, %d sessions", time.Since(start), len(run.Sessions()))
	}
	r.pool.balanced(t)
}

// A run that went back to the queue after spending an attempt keeps its deadline; a clock set
// back gives it no more than one whole budget; one that did no work starts a new one.
func TestAReadmittedRunKeepsItsDeadline(t *testing.T) {
	for _, c := range []struct {
		name     string
		attempts int
		stored   time.Duration
		min, max time.Duration
	}{
		{"a session had started", 1, 100 * time.Second, 90 * time.Second, 100 * time.Second},
		{"the clock was set back", 1, 10 * time.Hour, 590 * time.Second, 600 * time.Second},
		{"a session had started, its attempt uncounted", 0, 100 * time.Second, 90 * time.Second, 100 * time.Second},
		{"past its deadline", 1, -time.Second, -time.Hour, 0},
	} {
		r := newRig(t, rigOptions{profiles: map[string]string{defaultProfile: budgeted}})
		r.submit("run-1", defaultProfile)
		if err := r.st.SetDeadline("run-1", time.Now().Add(c.stored)); err != nil {
			t.Fatal(err)
		}
		if err := r.st.UpdateAttempts("run-1", c.attempts); err != nil {
			t.Fatal(err)
		}
		p, err := r.sch.resolve(defaultProfile)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := r.sch.runLimit(r.job("run-1"), p); got < c.min || got > c.max {
			t.Errorf("%s: %s, want %s to %s", c.name, got, c.min, c.max)
		}
	}
}

// One already past its stored deadline starts no further session and ends as the deadline.
func TestARunPastItsDeadlineStartsNoSession(t *testing.T) {
	run := runnertest.New()
	r := newRig(t, rigOptions{runner: run, profiles: map[string]string{defaultProfile: budgeted}})
	r.submit("run-1", defaultProfile)
	if err := errors.Join(r.st.SetDeadline("run-1", time.Now().Add(-time.Second)), r.st.UpdateAttempts("run-1", 1)); err != nil {
		t.Fatal(err)
	}
	r.tick()
	if j := r.job("run-1"); j.State != store.StateFailed || j.FailureClass != store.FailureDeadline || len(run.Sessions()) != 0 {
		t.Fatalf("%s %s, %d sessions", j.State, j.FailureClass, len(run.Sessions()))
	}
	r.pool.balanced(t)
}

func TestASpentBudgetIsNeverRetriedAndIsNamedInTheEvent(t *testing.T) {
	run := runnertest.New(func(context.Context, runner.Session) (*runner.Result, error) {
		return &runner.Result{Usage: map[string]any{"budget_exhausted": "tool_calls"}, ExitCode: 1},
			runner.Wrap(runner.BudgetExhausted, errors.New("refused"))
	})
	r := newRig(t, rigOptions{runner: run, cloud: "home-cloud", outbox: true, profiles: map[string]string{defaultProfile: budgeted}})
	j := r.submit("run-1", defaultProfile)
	r.tick()
	got := r.job("run-1")
	if got.State != store.StateFailed || got.FailureClass != store.FailureBudget || got.BudgetExhausted != "tool_calls" ||
		got.RetriedByRunID != "" || len(run.Sessions()) != 1 {
		t.Fatalf("%s %s %q, %d sessions", got.State, got.FailureClass, got.BudgetExhausted, len(run.Sessions()))
	}
	e, err := JobFinishedEvent("svc:orchestrator", "hnx/", got, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var d JobFinishedData
	if err := json.Unmarshal(mustJSON(t, e.Data), &d); err != nil || d.TraceID != j.TraceID || d.Budget != "tool_calls" || d.Outcome != OutcomeTimeout {
		t.Fatalf("%v %v", e.Data, err)
	}
}

type records struct {
	mu   sync.Mutex
	list func(tag string) ([]runspend.Record, error)
}

func (u *records) Records(_ context.Context, tag string, _, _ time.Time) ([]runspend.Record, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.list(tag)
}

// The gateway's records alone are the typed signal too: the run is not retried, moved or run on
// the cloud. A refusal with neither signal is an ordinary failure.
func TestTheGatewaysRecordsShowARefusal(t *testing.T) {
	for _, shown := range []bool{true, false} {
		u := &records{}
		var traceID string
		u.list = func(string) ([]runspend.Record, error) {
			if !shown {
				return []runspend.Record{{KeyAlias: "watcher", TraceID: traceID, Status: 403, ErrorCode: "tlp_refused", TraceVerified: true}}, nil
			}
			return []runspend.Record{{KeyAlias: "watcher", TraceID: traceID, Status: 403, ErrorCode: "run_budget_exhausted", TraceVerified: true}}, nil
		}
		run := runnertest.New(runnertest.Fail(runner.BackendFault, "403 run_budget_exhausted"))
		r := newRig(t, rigOptions{runner: run, cloud: "home-cloud", profiles: map[string]string{defaultProfile: budgeted},
			tweak: func(c *Config) { c.Usage = u }})
		traceID = r.submit("run-1", defaultProfile).TraceID
		r.tick()
		j, n := r.job("run-1"), len(run.Sessions())
		switch {
		case shown && (j.FailureClass != store.FailureBudget || n != 1 || j.BudgetExhausted != ""):
			t.Errorf("shown: %s, %d sessions", j.FailureClass, n)
		case !shown && (j.FailureClass == store.FailureBudget || n < 6):
			t.Errorf("not shown: %s, %d sessions", j.FailureClass, n)
		}
	}
}

func TestTheBackstopCancelsAnOverspentRunAndNothingElse(t *testing.T) {
	var mu sync.Mutex
	var traceID string
	over, broken := false, true
	u := &records{}
	u.list = func(tag string) ([]runspend.Record, error) {
		mu.Lock()
		defer mu.Unlock()
		if broken {
			return nil, errors.New("connection refused")
		}
		list := []runspend.Record{{KeyAlias: "watcher", TraceID: traceID, TurnID: "1", Status: 200, InputTokens: 900, ToolCalls: 10},
			{KeyAlias: "watcher", TraceID: traceID, TurnID: "2", Status: 200, InputTokens: 100, ToolCalls: 2},
			// another run's calls count for nothing
			{TraceID: "0123", TurnID: "3", Status: 200, InputTokens: 99999}}
		if over {
			list = append(list, runspend.Record{KeyAlias: "watcher", TraceID: traceID, TurnID: "5", Status: 200, ToolCalls: 10},
				runspend.Record{KeyAlias: "watcher", TraceID: traceID, TurnID: "6", Status: 200, ToolCalls: 10})
		}
		return list, nil
	}
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	run := runnertest.New(signalled(started, runnertest.Block(release, "ok", nil)))
	r := newRig(t, rigOptions{runner: run, outbox: true, profiles: map[string]string{defaultProfile: budgeted},
		tweak: func(c *Config) { c.Usage = u }})
	j := r.submit("run-1", defaultProfile)
	mu.Lock()
	traceID = j.TraceID
	mu.Unlock()
	done := r.tickAsync(context.Background())
	<-started
	r.sch.CheckSpend(context.Background())
	r.sch.CheckSpend(context.Background())
	if r.sch.UsageGap().IsZero() {
		t.Fatal("a failed read left no gap")
	}
	if _, readable, errs := r.sch.UsageReads(); readable || errs != 2 {
		t.Fatalf("readable %v, %d errors", readable, errs)
	}
	if n := strings.Count(strings.Join(r.log.all(), "\n"), "cannot be read"); n != 1 {
		t.Fatalf("said %d times", n)
	}
	mu.Lock()
	broken = false
	mu.Unlock()
	r.sch.CheckSpend(context.Background())
	if got := r.job("run-1").State; got != store.StateRunning {
		t.Fatalf("a run within one reply of its budget is %s", got)
	}
	if strings.Contains(strings.Join(r.log.all(), "\n"), "cancelling it") {
		t.Fatal("a run within one reply of its budget was cancelled")
	}
	mu.Lock()
	over = true
	mu.Unlock()
	r.sch.CheckSpend(context.Background())
	waitClosed(t, done, "the tick")
	got := r.job("run-1")
	if got.State != store.StateFailed || got.FailureClass != store.FailureBudget || got.BudgetExhausted != "tool_calls" || got.RetriedByRunID != "" {
		t.Fatalf("%s %s %q retried by %q", got.State, got.FailureClass, got.BudgetExhausted, got.RetriedByRunID)
	}
	r.pool.balanced(t)
}

// A run the fleet stop ends is cancelled, not budget, even as the backstop finds it overspent.
func TestAStoppedRunIsCancelledNotBudget(t *testing.T) {
	u := &records{}
	var traceID string
	u.list = func(string) ([]runspend.Record, error) {
		return []runspend.Record{{KeyAlias: "watcher", TraceID: traceID, TurnID: "1", InputTokens: 5000}, {KeyAlias: "watcher", TraceID: traceID, TurnID: "2", InputTokens: 5000},
			{KeyAlias: "watcher", TraceID: traceID, TurnID: "3", InputTokens: 5000}}, nil
	}
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	run := runnertest.New(signalled(started, runnertest.Block(release, "ok", nil)))
	r, _ := fleetRig(t, rigOptions{runner: run, profiles: map[string]string{defaultProfile: budgeted},
		tweak: func(c *Config) { c.Usage = u }}, nil)
	traceID = r.submit("run-1", defaultProfile).TraceID
	done := r.tickAsync(context.Background())
	<-started
	if err := r.sch.Fleet().Stop(); err != nil {
		t.Fatal(err)
	}
	r.sch.CheckSpend(context.Background())
	waitClosed(t, done, "the tick")
	if j := r.job("run-1"); j.State != store.StateCancelled || j.BudgetExhausted != "" {
		t.Fatalf("%s %q", j.State, j.BudgetExhausted)
	}
}

// The run keeps its trace over a restart and gets a token of its own again.
func TestARestartKeepsTheTraceAndMintsAgain(t *testing.T) {
	src := tokenSource(t)
	var got seen
	release := make(chan struct{})
	close(release)
	r := newRig(t, rigOptions{runner: runnertest.New(got.step(src, runnertest.Block(release, "ok", nil))),
		profiles: map[string]string{defaultProfile: budgeted}, tweak: func(c *Config) { c.Tokens = src }})
	j := r.submit("run-1", defaultProfile)
	if err := r.st.UpdateState("run-1", store.StateQueued, store.StateAdmitted); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.st.ReconcileOrphans(); err != nil {
		t.Fatal(err)
	}
	r.tick()
	if len(got.traces) != 1 || got.traces[0] != j.TraceID || got.tokens[0] == "" || r.job("run-1").TraceID != j.TraceID {
		t.Fatalf("traces %v", got.traces)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestTheRuntimeNeverPassesTheJobDeadline(t *testing.T) {
	r := newRig(t, rigOptions{jobLimit: time.Minute, profiles: map[string]string{defaultProfile: budgeted}})
	r.submit("run-1", defaultProfile)
	p, err := r.sch.resolve(defaultProfile)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := r.sch.runLimit(r.job("run-1"), p); got > time.Minute {
		t.Fatalf("%s is past the job deadline", got)
	}
}

// The deadline is stored as a session starts, and only then.
func TestTheDeadlineIsStoredByTheFirstSession(t *testing.T) {
	r := newRig(t, rigOptions{profiles: map[string]string{defaultProfile: budgeted}})
	r.submit("run-1", defaultProfile)
	p, err := r.sch.resolve(defaultProfile)
	if err != nil {
		t.Fatal(err)
	}
	_, started := r.sch.runLimit(r.job("run-1"), p)
	if r.job("run-1").Deadline != nil {
		t.Fatal("stored before any session")
	}
	r.tick()
	stored := r.job("run-1").Deadline
	if started == nil || stored == nil || time.Until(*stored) > 600*time.Second {
		t.Fatalf("%v", stored)
	}
}

// The records are read with a margin around the run, for a gateway whose clock differs.
func TestTheUsageReadHasATimeMargin(t *testing.T) {
	u := &windowed{}
	r := newRig(t, rigOptions{runner: runnertest.New(runnertest.Fail(runner.TurnFailed, "no")),
		profiles: map[string]string{defaultProfile: budgeted}, tweak: func(c *Config) { c.Usage = u }})
	j := r.submit("run-1", defaultProfile)
	r.tick()
	if u.since.IsZero() || u.since.After(j.CreatedAt.Add(-59*time.Minute)) || u.until.Before(time.Now().Add(59*time.Minute)) {
		t.Fatalf("read %v to %v for a run created %v", u.since, u.until, j.CreatedAt)
	}
}

type windowed struct{ since, until time.Time }

func (w *windowed) Records(_ context.Context, _ string, since, until time.Time) ([]runspend.Record, error) {
	w.since, w.until = since, until
	return nil, nil
}

// A run that did model work and is nowhere in the records shows the backstop sees nothing of it.
func TestARunMissingFromTheRecordsIsNotReadable(t *testing.T) {
	for _, found := range []bool{true, false} {
		var tag string
		u := &records{}
		u.list = func(got string) ([]runspend.Record, error) {
			tag = got
			if !found {
				return nil, nil
			}
			return []runspend.Record{{KeyAlias: "watcher", GatewayTag: got, TurnID: "1", InputTokens: 5}}, nil
		}
		run := runnertest.New(func(context.Context, runner.Session) (*runner.Result, error) {
			return &runner.Result{Response: "ok", Usage: map[string]any{"input_tokens": 5}}, nil
		})
		r := newRig(t, rigOptions{runner: run, profiles: map[string]string{defaultProfile: budgeted},
			tweak: func(c *Config) { c.Usage = u }})
		r.submit("run-1", defaultProfile)
		r.tick()
		if r.sch.UsageGap().IsZero() != found {
			t.Fatalf("found %v: gap %v", found, r.sch.UsageGap())
		}
		if _, readable, _ := r.sch.UsageReads(); readable != found || tag == "" {
			t.Errorf("found %v: readable %v, tag %q", found, readable, tag)
		}
	}
}

// One run whose read fails leaves the others watched; a gateway that cannot be reached ends the
// pass.
func TestAFailedReadDoesNotEndThePass(t *testing.T) {
	for _, unreachable := range []bool{false, true} {
		var mu sync.Mutex
		ids := map[string]string{} // tag -> trace
		reads := 0
		u := &records{}
		u.list = func(tag string) ([]runspend.Record, error) {
			mu.Lock()
			defer mu.Unlock()
			reads++
			if strings.HasSuffix(tag, "run-1") {
				if unreachable {
					return nil, runspend.ErrUnreachable
				}
				return nil, errors.New("not a reply")
			}
			var list []runspend.Record
			for n := range 3 {
				list = append(list, runspend.Record{KeyAlias: "watcher", TraceID: ids[tag], GatewayTag: tag, TurnID: fmt.Sprint(n), InputTokens: 1500})
			}
			return list, nil
		}
		release := make(chan struct{})
		started := make(chan struct{}, 2)
		block := runnertest.Block(release, "ok", nil)
		run := runnertest.New(func(ctx context.Context, s runner.Session) (*runner.Result, error) {
			started <- struct{}{} // one for each session
			return block(ctx, s)
		})
		r := newRig(t, rigOptions{runner: run, concur: 2, backends: []backends.Backend{{Name: "engine-a", Home: "home-a", MaxConcurrent: 2}},
			profiles: map[string]string{defaultProfile: budgeted}, tweak: func(c *Config) { c.Usage = u }})
		for _, id := range []string{"run-1", "run-2"} {
			j := r.submit(id, defaultProfile)
			ids["hnx/"+id] = j.TraceID
		}
		done := r.tickAsync(context.Background())
		<-started
		<-started
		r.sch.CheckSpend(context.Background())
		want := 2
		if unreachable {
			want = 1
		}
		mu.Lock()
		got := reads
		mu.Unlock()
		if got != want {
			t.Errorf("unreachable %v: %d reads, want %d", unreachable, got, want)
		}
		if !unreachable {
			r.waitState("run-2", store.StateFailed)
		}
		close(release)
		waitClosed(t, done, "the tick")
	}
}

// The backstop cancels a run as the controller shuts down: it ends as the budget and no retry is
// made of it, by either.
func TestABackstopCancelDuringAShutdownIsNotRetried(t *testing.T) {
	u := &records{}
	var traceID string
	u.list = func(tag string) ([]runspend.Record, error) {
		var list []runspend.Record
		for n := range 3 {
			list = append(list, runspend.Record{KeyAlias: "watcher", TraceID: traceID, TurnID: fmt.Sprint(n), InputTokens: 1500})
		}
		return list, nil
	}
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	// the session outlives its cancel until released, so the shutdown arrives in between
	run := runnertest.New(signalled(started, func(ctx context.Context, _ runner.Session) (*runner.Result, error) {
		<-ctx.Done()
		<-release
		return &runner.Result{Usage: map[string]any{}, ExitCode: -1}, runner.Wrap(runner.KilledByController, errors.New("killed"))
	}))
	r := newRig(t, rigOptions{runner: run, profiles: map[string]string{defaultProfile: budgeted}, tweak: func(c *Config) { c.Usage = u }})
	traceID = r.submit("run-1", defaultProfile).TraceID
	ctx, shutdown := context.WithCancel(context.Background())
	done := r.tickAsync(ctx)
	<-started
	r.sch.CheckSpend(context.Background())
	shutdown()
	close(release)
	waitClosed(t, done, "the tick")
	j := r.job("run-1")
	if j.State != store.StateFailed || j.FailureClass != store.FailureBudget || j.RetriedByRunID != "" || j.BudgetExhausted != "input_tokens" {
		t.Fatalf("%s %s %q retried by %q", j.State, j.FailureClass, j.BudgetExhausted, j.RetriedByRunID)
	}
}

// A run queued before the upgrade has no trace; without one it would get no token.
func TestARunFromBeforeTheTraceColumnGetsATraceAndAToken(t *testing.T) {
	var tokens []string
	var sent string
	run := runnertest.New(func(_ context.Context, s runner.Session) (*runner.Result, error) {
		tokens, sent = s.RunTokens, s.Trace
		return &runner.Result{Response: "ok"}, nil
	})
	r := newRig(t, rigOptions{runner: run, profiles: map[string]string{defaultProfile: budgeted},
		tweak: func(c *Config) { c.Tokens = tokenSource(t) }})
	r.submit("run-1", defaultProfile)
	db, err := sql.Open("sqlite", r.path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE jobs SET trace_id = NULL`); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, r.tickAsync(context.Background()), "the tick")
	trace := r.job("run-1").TraceID
	if len(trace) != 32 || !strings.Contains(sent, trace) || len(tokens) != 1 {
		t.Fatalf("trace %q, sent %q, tokens %v", trace, sent, tokens)
	}
}

type dropping struct {
	records
	count uint64
}

func (d *dropping) Dropped(context.Context) (uint64, error) { return d.count, nil }

// Records the gateway dropped leave a gap the controller remembers, with no run to read.
func TestDroppedRecordsLeaveAGap(t *testing.T) {
	d := &dropping{}
	r := newRig(t, rigOptions{tweak: func(c *Config) { c.Usage = d }})
	r.sch.CheckSpend(context.Background())
	if !r.sch.UsageGap().IsZero() {
		t.Fatal("a gap with nothing dropped")
	}
	d.count = 3
	r.sch.CheckSpend(context.Background())
	first := r.sch.UsageGap()
	r.sch.CheckSpend(context.Background())
	if first.IsZero() || !r.sch.UsageGap().Equal(first) {
		t.Fatalf("gap %v then %v", first, r.sch.UsageGap())
	}
	if n := strings.Count(strings.Join(r.log.all(), "\n"), "dropped 3 usage records"); n != 1 {
		t.Fatalf("said %d times", n)
	}
}

// With both verifiers' keys, a profile without a key alias still gets the broker's token, and each
// reason a run lacks a token is said once.
func TestARunThatLacksATokenSaysWhyOnce(t *testing.T) {
	keys, err := runauth.Load(&config.RunTokens{
		Gateway: &config.TokenKeys{SigningKid: "g", Keys: map[string]config.SecretRef{"g": {Env: "G"}}},
		Broker:  &config.TokenKeys{SigningKid: "b", Keys: map[string]config.SecretRef{"b": {Env: "B"}}},
	}, func(name string) (string, bool) { return name + " " + testKey, true })
	if err != nil {
		t.Fatal(err)
	}
	src := runauth.NewSource()
	src.SetKeys(keys)
	run := runnertest.New()
	r := newRig(t, rigOptions{runner: run, tweak: func(c *Config) { c.Tokens = src },
		profiles: map[string]string{defaultProfile: strings.Replace(budgeted, "gateway_key_alias: watcher\n", "", 1)}})
	r.submit("run-1", defaultProfile)
	r.tick()
	r.submit("run-2", defaultProfile)
	r.tick()
	for _, s := range run.Sessions() {
		if !slices.Equal(s.RunTokens, []string{runner.RunTokenBroker}) {
			t.Fatal(s.RunTokens)
		}
	}
	said := func(why string) (n int) {
		for _, line := range r.log.all() {
			if strings.Contains(line, "gets no run token"+why) {
				n++
			}
		}
		return n
	}
	if said(" for the gateway: its profile has no gateway_key_alias") != 1 {
		t.Fatal(r.log.all())
	}
	prof, err := r.cfg.Profiles.Resolve(defaultProfile)
	if err != nil {
		t.Fatal(err)
	}
	d := &dispatch{job: r.job("run-1"), prof: prof}
	for range 2 {
		r.sch.issue(context.Background(), d)() // a context with no deadline
	}
	if said(": the run has no deadline") != 1 || len(d.session.RunTokens) != 0 {
		t.Fatal(r.log.all())
	}
}
