// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/accept"
	"github.com/homelab-next/homelab-next/orchestrator/internal/config"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runauth"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner/runnertest"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runpack"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
	"github.com/homelab-next/homelab-next/orchestrator/internal/trace"
)

const (
	passProfile = "local_only: true\nprompt_context:\n  run_pack: true\n"
	passA       = "0000000000000000000000000000000a"
	passB       = "0000000000000000000000000000000b"
	runA        = "000000000000000000000000000000a1"
	runB        = "000000000000000000000000000000b1"
	runC        = "000000000000000000000000000000c1"
)

// submitPass stores a queued memory pass of agent.
func (r *rig) submitPass(id, agent string) *store.Job {
	r.t.Helper()
	j := &store.Job{RunID: id, AgentKey: agent, Priority: 50, State: store.StateQueued, Purpose: runpack.PurposeConsolidate,
		IdempotencyKey: "idem-" + id, CreatedAt: time.Now().UTC()}
	if err := r.st.CreateJob(j); err != nil {
		r.t.Fatal(err)
	}
	return j
}

// passRig has the two profiles watcher and other, both with a pack.
func passRig(t *testing.T, h *scripted, o rigOptions, tweak func(*Config)) *rig {
	t.Helper()
	b := builder(t, h, 5*time.Second)
	if o.profiles == nil {
		o.profiles = map[string]string{defaultProfile: passProfile, "other": passProfile}
	}
	o.concur = 4
	o.tweak = func(c *Config) {
		c.Packs = b
		if tweak != nil {
			tweak(c)
		}
	}
	return newRig(t, o)
}

func TestPass_AProfileWithoutAPackFailsBeforeAnyAttempt(t *testing.T) {
	for name, c := range map[string]struct {
		profile string
		tweak   func(*Config)
	}{
		"no run_pack block":    {passProfile, func(c *Config) { c.Packs = nil }},
		"the setting off":      {"local_only: true\n", nil},
		"not local_only":       {"prompt_context:\n  run_pack: true\n", nil},
		"not the agent runner": {passProfile, func(c *Config) { c.PackAgent = func(string) bool { return false } }},
	} {
		t.Run(name, func(t *testing.T) {
			h := &scripted{}
			r := passRig(t, h, rigOptions{profiles: map[string]string{defaultProfile: c.profile}}, c.tweak)
			if r.sch.PassReady(defaultProfile) {
				t.Error("PassReady says a pass could run")
			}
			r.submitPass(passA, defaultProfile)
			r.tick()
			j := r.job(passA)
			if n := len(r.run.(*runnertest.Runner).Sessions()); n != 0 || len(h.requests) != 0 || j.State != store.StateFailed ||
				j.Attempts != 0 || !strings.HasSuffix(j.ResponseBody+j.LocalFailedReason, "pack-off") {
				t.Fatalf("%d sessions, %d requests, job = %+v", n, len(h.requests), j)
			}
		})
	}
}

// gated answers a session once its run's gate is closed, at once without one.
func gated(started chan<- string, gates map[string]chan struct{}) runnertest.Step {
	return func(ctx context.Context, s runner.Session) (*runner.Result, error) {
		started <- s.RunID
		if g := gates[s.RunID]; g != nil {
			select {
			case <-g:
			case <-ctx.Done():
				return &runner.Result{}, ctx.Err()
			}
		}
		return &runner.Result{Response: "ok", Usage: map[string]any{}}, nil
	}
}

func (r *rig) wantState(state store.State, ids ...string) {
	r.t.Helper()
	for _, id := range ids {
		if j := r.job(id); j.State != state {
			r.t.Errorf("run %s is %s, want %s (%s)", id, j.State, state, j.ResponseBody+j.LocalFailedReason)
		}
	}
}

func TestPass_WaitsForARunningRunOfItsKeyAndForNoOtherKey(t *testing.T) {
	started, gates := make(chan string, 8), map[string]chan struct{}{runA: make(chan struct{})}
	r := passRig(t, &scripted{}, rigOptions{runner: runnertest.New(gated(started, gates))}, nil)
	r.submit(runA, defaultProfile)
	first := r.tickAsync(context.Background())
	<-started
	r.submitPass(passA, defaultProfile)
	r.submitPass(passB, "other")
	r.tick()
	r.wantState(store.StateQueued, passA)
	r.wantState(store.StateDone, passB)
	if r.pool.Pool.HoldsReservation(passA) {
		t.Error("a waiting pass holds a backend")
	}
	close(gates[runA])
	<-first
	r.tick()
	r.wantState(store.StateDone, runA, passA)
}

func TestPass_ARunWaitsForTheRunningPassOfItsKeyAndForNoOtherKey(t *testing.T) {
	started, gates := make(chan string, 8), map[string]chan struct{}{passA: make(chan struct{})}
	r := passRig(t, &scripted{}, rigOptions{runner: runnertest.New(gated(started, gates))}, nil)
	r.submitPass(passA, defaultProfile)
	first := r.tickAsync(context.Background())
	<-started
	r.submit(runA, defaultProfile)
	r.submit(runB, "other")
	r.tick()
	r.wantState(store.StateQueued, runA)
	r.wantState(store.StateDone, runB)
	if r.pool.Pool.HoldsReservation(runA) {
		t.Error("a waiting run holds a backend")
	}
	close(gates[passA])
	<-first
	r.tick()
	r.wantState(store.StateDone, passA, runA)
}

// A waiting pass holds no run back, so a busy profile never queues behind it; it starts at the
// first admission with no run of its key live, ahead of the runs submitted after it. While there is
// never such a moment it stays queued.
func TestPass_ABusyProfileRunsPastAWaitingPassWhichStartsWhenTheProfileIsIdleOnce(t *testing.T) {
	started := make(chan string, 8)
	gates := map[string]chan struct{}{runA: make(chan struct{}), runB: make(chan struct{}), passA: make(chan struct{})}
	r := passRig(t, &scripted{}, rigOptions{runner: runnertest.New(gated(started, gates))}, nil)
	r.submit(runA, defaultProfile)
	first := r.tickAsync(context.Background())
	<-started
	r.submitPass(passA, defaultProfile)
	r.submit(runB, defaultProfile)
	second := r.tickAsync(context.Background())
	if got := <-started; got != runB {
		t.Fatalf("started %s, want the run submitted after the pass", got)
	}
	close(gates[runA])
	<-first
	r.tick() // runB still runs: the profile was never idle
	r.wantState(store.StateQueued, passA)
	close(gates[runB])
	<-second
	r.submit(runC, defaultProfile)
	third := r.tickAsync(context.Background())
	if got := <-started; got != passA {
		t.Fatalf("started %s, want the pass", got)
	}
	r.wantState(store.StateQueued, runC)
	close(gates[passA])
	<-third
	r.tick()
	r.wantState(store.StateDone, passA, runC)
}

func TestPass_TheRequestHoldsItsOwnKeysFinishedRunsAndNoDispatch(t *testing.T) {
	h := &scripted{}
	r := passRig(t, h, rigOptions{}, func(c *Config) { c.PackKeepDays = 3 })
	finish := func(id, agent string, state store.State, ago time.Duration) {
		t.Helper()
		at := time.Now().UTC().Add(-ago)
		j := &store.Job{RunID: id, AgentKey: agent, State: state, CreatedAt: at, FinishedAt: &at, SessionID: "s-" + id[30:],
			Shadow: state == store.StateCancelled, IdempotencyKey: id}
		if err := r.st.CreateJob(j); err != nil {
			t.Fatal(err)
		}
		if err := r.st.UpdatePackRecord(id, store.PackRecord{PackID: "sha256:" + id, SHA256: id, Bytes: 1}); err != nil {
			t.Fatal(err)
		}
	}
	// nothing to read: superseded in the queue, and ended with no pack
	for id, state := range map[string]store.State{"00000000000000000000000000000007": store.StateCancelled,
		"00000000000000000000000000000008": store.StateDone} {
		at := time.Now().UTC().Add(-time.Hour)
		if err := r.st.CreateJob(&store.Job{RunID: id, AgentKey: defaultProfile, State: state, CreatedAt: at, FinishedAt: &at,
			IdempotencyKey: id}); err != nil {
			t.Fatal(err)
		}
	}
	// another agent's run, still live, names the session of run 03: neither can be told apart
	if err := r.st.CreateJob(&store.Job{RunID: "00000000000000000000000000000009", AgentKey: "other", State: store.StateRunning,
		CreatedAt: time.Now().UTC(), SessionID: "s-03", IdempotencyKey: "live"}); err != nil {
		t.Fatal(err)
	}
	finish("00000000000000000000000000000001", defaultProfile, store.StateDone, time.Hour)
	finish("00000000000000000000000000000002", defaultProfile, store.StateFailed, 3*time.Hour)
	finish("00000000000000000000000000000003", defaultProfile, store.StateBudgetKilled, 2*time.Hour)
	finish("00000000000000000000000000000004", defaultProfile, store.StateCancelled, 71*time.Hour)
	finish("00000000000000000000000000000005", defaultProfile, store.StateDone, 73*time.Hour) // records retired
	finish("00000000000000000000000000000006", "other", store.StateDone, time.Hour)
	r.submitPass(passA, defaultProfile)
	r.tick()
	r.wantState(store.StateDone, passA)
	if len(h.requests) != 1 {
		t.Fatalf("%d requests", len(h.requests))
	}
	req := h.requests[0]
	var got []string
	for _, x := range req.Runs {
		got = append(got, x.RunID[30:]+" "+x.SessionID+" "+x.State+" "+fmt.Sprint(x.Shadow))
		if _, err := time.Parse(time.RFC3339Nano, x.FinishedAt); err != nil {
			t.Error(err)
		}
	}
	want := []string{"04 s-04 cancelled true", "02 s-02 failed false", "03  budget_killed false", "01 s-01 done false"}
	if !slices.Equal(got, want) || req.Dispatch != nil || req.Purpose != runpack.PurposeConsolidate {
		t.Fatalf("runs = %v, dispatch %v, purpose %q", got, req.Dispatch, req.Purpose)
	}
}

// manyRuns is a store with n finished runs of every agent.
type manyRuns struct {
	Store
	n, id int // n runs, with session ids of id bytes
}

func (m manyRuns) FinishedRuns(_ string, _ time.Time, limit int) ([]store.FinishedRun, error) {
	out := make([]store.FinishedRun, min(m.n, limit))
	for i := range out {
		out[i] = store.FinishedRun{RunID: fmt.Sprintf("%032x", i), SessionID: strings.Repeat("s", m.id), State: store.StateBudgetKilled,
			FinishedAt: "2026-01-15T10:00:00.123456789Z"}
	}
	return out, nil
}

func TestPass_MoreThan4999RowsFailThePassAndNoneAreCut(t *testing.T) {
	for n, want := range map[int]store.State{4999: store.StateDone, 5000: store.StateFailed} {
		h := &scripted{}
		r := passRig(t, h, rigOptions{}, func(c *Config) { c.Store = manyRuns{c.Store, n, 36} })
		r.submitPass(passA, defaultProfile)
		r.tick()
		j := r.job(passA)
		if j.State != want {
			t.Fatalf("%d rows: %s %s", n, j.State, j.ResponseBody+j.LocalFailedReason)
		}
		if n == 4999 && (len(h.requests) != 1 || len(h.requests[0].Runs) != n) {
			t.Errorf("the request does not hold all %d rows", n)
		}
		if n == 5000 && (len(h.requests) != 0 || j.PackNotice != runpack.OverBound || !strings.HasSuffix(j.ResponseBody+j.LocalFailedReason, "pack-over-bound: more than 4999 finished runs in keep_days")) {
			t.Errorf("%d requests, notice %q %s", len(h.requests), j.PackNotice, j.ResponseBody+j.LocalFailedReason)
		}
	}
}

func TestPass_ARequestOverOneMiBSaysSo(t *testing.T) {
	h := &scripted{}
	r := passRig(t, h, rigOptions{}, func(c *Config) { c.Store = manyRuns{c.Store, 4999, 64} })
	r.submitPass(passA, defaultProfile)
	r.tick()
	j := r.job(passA)
	said := j.ResponseBody + j.LocalFailedReason
	if len(h.requests) != 0 || j.PackNotice != runpack.OverBound || !strings.Contains(said, "pack-over-bound: the request of 4999 finished runs is ") ||
		!strings.HasSuffix(said, " bytes, at most 1048576") {
		t.Fatalf("%d requests, notice %q: %s", len(h.requests), j.PackNotice, said)
	}
}

// A controller from before jobs.purpose reads a queued pass's row as agent key "pass.<key>",
// which names no profile: it fails the row and starts no session.
func TestPass_AKeyAsAnOlderControllerReadsItStartsNoSession(t *testing.T) {
	h := &scripted{}
	r := passRig(t, h, rigOptions{}, nil)
	r.submit(runA, "pass."+defaultProfile)
	r.tick()
	j := r.job(runA)
	if n := len(r.run.(*runnertest.Runner).Sessions()); n != 0 || len(h.requests) != 0 || j.State != store.StateFailed ||
		!strings.Contains(j.ResponseBody+j.LocalFailedReason, "no profile is registered") {
		t.Fatalf("%d sessions, job = %+v", n, j)
	}
}

func TestPass_TheSessionHoldsNoToolNoBrokerTokenAndThePassBudgets(t *testing.T) {
	keys, err := runauth.Load(&config.RunTokens{Gateway: &config.TokenKeys{SigningKid: "k2", Keys: map[string]config.SecretRef{"k2": {Env: "NEW"}}},
		Broker: &config.TokenKeys{SigningKid: "b1", Keys: map[string]config.SecretRef{"b1": {Env: "BROKER"}}}}, func(name string) (string, bool) { return name + " " + testKey, true })
	if err != nil {
		t.Fatal(err)
	}
	src := runauth.NewSource()
	src.SetKeys(keys)
	var token []byte
	var brokerErr error
	run := runnertest.New(func(_ context.Context, s runner.Session) (*runner.Result, error) {
		token, _ = src.RunToken(s.RunID, runner.RunTokenGateway)
		_, brokerErr = src.RunToken(s.RunID, runner.RunTokenBroker)
		return &runner.Result{Response: "ok", Usage: map[string]any{}}, nil
	})
	r := passRig(t, &scripted{}, rigOptions{runner: run, profiles: map[string]string{defaultProfile: budgeted + passProfile}},
		func(c *Config) { c.Tokens = src })
	j := r.submitPass(passA, defaultProfile)
	r.tick()
	r.wantState(store.StateDone, passA)
	s := run.Sessions()[0]
	if s.Purpose != runpack.PurposeConsolidate || !slices.Equal(s.Toolsets, []string{runner.NoTools}) || s.Servers == nil || len(s.Servers) != 0 {
		t.Errorf("session = %q %v %v", s.Purpose, s.Toolsets, s.Servers)
	}
	if (s.Budgets != runner.Budgets{InputTokens: 100000, OutputTokens: 8000}) {
		t.Errorf("session budgets = %+v", s.Budgets)
	}
	if !slices.Equal(s.RunTokens, []string{runner.RunTokenGateway}) || brokerErr == nil {
		t.Errorf("tokens = %v, broker token held: %v", s.RunTokens, brokerErr == nil)
	}
	key, err := trace.NewKey([]byte("NEW " + testKey))
	if err != nil {
		t.Fatal(err)
	}
	claims, err := trace.VerifyRunToken(string(token), trace.Verification{Keys: map[string]trace.Key{"k2": key},
		Audience: trace.AudienceGateway, Now: time.Now(), TraceID: j.TraceID, KeyAlias: "watcher"})
	if err != nil {
		t.Fatal(err)
	}
	b := claims.Budgets
	if b.MaxInputTokens != 100000 || b.MaxOutputTokens != 8000 || b.MaxRuntimeS != 900 || b.MaxToolCalls != 0 || b.MaxCost != nil || len(b.WrapUpTools) != 0 {
		t.Errorf("claims = %+v", b)
	}
}

func TestPass_AResultWithoutBudgetsIsNoPack(t *testing.T) {
	for name, budgets := range map[string]any{
		"none":           nil,
		"no tool budget": map[string]any{"max_input_tokens": 1, "max_output_tokens": 1, "max_runtime_s": 1},
		"no input":       map[string]any{"max_input_tokens": 0, "max_output_tokens": 1, "max_runtime_s": 1, "max_tool_calls": 0},
	} {
		h := &scripted{edit: func(_ runpack.Request, f *packFiles) {
			delete(f.result, "pass")
			if budgets != nil {
				f.result["pass"] = map[string]any{"budgets": budgets}
			}
		}}
		r := passRig(t, h, rigOptions{}, nil)
		r.submitPass(passA, defaultProfile)
		r.tick()
		j := r.job(passA)
		if n := len(r.run.(*runnertest.Runner).Sessions()); n != 0 || j.State != store.StateFailed || j.PackNotice != runpack.Mismatch {
			t.Errorf("%s: %d sessions, %s notice %q", name, n, j.State, j.PackNotice)
		}
	}
}

func TestPass_ItsAnswerIsNotHeldToTheProfilesFindingsOrContract(t *testing.T) {
	c, err := accept.Parse([]byte(strings.Replace(acceptContract, "%s", accept.ModeEnforce, 1)))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	r := passRig(t, &scripted{}, rigOptions{profiles: map[string]string{defaultProfile: findingsProfile + passProfile}},
		func(cfg *Config) {
			cfg.TreeRoot = root
			cfg.Acceptance = map[string]*accept.Contract{defaultProfile: c}
		})
	r.submitPass(passA, defaultProfile)
	r.tick()
	r.wantState(store.StateDone, passA)
}

func TestPass_ARetryKeepsThePurpose(t *testing.T) {
	run := runnertest.New(runnertest.Fail(runner.KilledExternally, "killed"))
	r := passRig(t, &scripted{}, rigOptions{runner: run}, nil)
	r.submitPass(passA, defaultProfile)
	r.tick()
	j := r.job(passA)
	if j.RetriedByRunID == "" {
		t.Fatalf("no retry: %+v", j)
	}
	if got := r.job(j.RetriedByRunID); got.Purpose != runpack.PurposeConsolidate {
		t.Errorf("the retry's purpose = %q", got.Purpose)
	}
}

// What reads started or failed takes it for the agent's own run, so a pass publishes finished alone.
func TestPass_PublishesItsFinishedEventAlone(t *testing.T) {
	run := runnertest.New(runnertest.Fail(runner.TurnCap, "broke"))
	r := passRig(t, &scripted{}, rigOptions{runner: run, outbox: true}, nil)
	r.submitPass(passA, defaultProfile)
	r.tick()
	r.wantState(store.StateFailed, passA)
	evs := outboxEvents(t, r.st, passA)
	if len(evs) != 1 || evs[EventJobFinished] == nil {
		t.Fatalf("a failed pass published %v", evs)
	}
	if d := evs[EventJobFinished]["data"].(map[string]any); d["purpose"] != "consolidate" || d["outcome"] != "failed" {
		t.Errorf("data = %v", d)
	}
	// an ordinary failed run still publishes all of them
	r.submit(runA, "other")
	r.tick()
	evs = outboxEvents(t, r.st, runA)
	if evs[EventJobStarted] == nil || evs[EventJobFailed] == nil || evs[EventJobFinished] == nil {
		t.Errorf("an ordinary failed run published %v", evs)
	}
	c := r.sch.Counters()
	if c.Finished[store.StateFailed] != 2 || c.FailedByAgent[defaultProfile] != 0 || c.FailedByAgent["other"] != 1 {
		t.Errorf("counters = %+v", c)
	}
	if _, ok := c.LastByAgent[defaultProfile]; ok {
		t.Errorf("a pass set the agent's latest outcome: %+v", c.LastByAgent)
	}
}
