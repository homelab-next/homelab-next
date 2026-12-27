// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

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
		{"spent an attempt", 1, 100 * time.Second, 90 * time.Second, 100 * time.Second},
		{"the clock was set back", 1, 10 * time.Hour, 590 * time.Second, 600 * time.Second},
		{"did no work", 0, 100 * time.Second, 590 * time.Second, 600 * time.Second},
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
		if got := r.sch.runLimit(r.job("run-1"), p); got < c.min || got > c.max {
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
				return []runspend.Record{{TraceID: traceID, Status: 403, ErrorCode: "tlp_refused", TraceVerified: true}}, nil
			}
			return []runspend.Record{{TraceID: traceID, Status: 403, ErrorCode: "run_budget_exhausted", TraceVerified: true}}, nil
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
		list := []runspend.Record{{TraceID: traceID, TurnID: "1", Status: 200, InputTokens: 900, ToolCalls: 10},
			{TraceID: traceID, TurnID: "2", Status: 200, InputTokens: 100, ToolCalls: 2},
			// another run's and a wrap-up turn's calls count for nothing
			{TraceID: "0123", TurnID: "3", Status: 200, InputTokens: 99999},
			{TraceID: traceID, TurnID: "4", Status: 200, ToolCalls: 50, BudgetPhase: "wrap-up"}}
		if over {
			list = append(list, runspend.Record{TraceID: traceID, TurnID: "5", Status: 200, ToolCalls: 5},
				runspend.Record{TraceID: traceID, TurnID: "6", Status: 200, ToolCalls: 5})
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
		return []runspend.Record{{TraceID: traceID, TurnID: "1", InputTokens: 5000}, {TraceID: traceID, TurnID: "2", InputTokens: 5000}}, nil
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
