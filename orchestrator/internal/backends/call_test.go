// SPDX-License-Identifier: Apache-2.0

package backends

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/homelab-next/homelab-next/orchestrator/internal/inference"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner/runnertest"
	"github.com/homelab-next/homelab-next/orchestrator/internal/scrape"
)

var noAffinity = Affinity{}

func cloudAnswers(other runnertest.Step) runnertest.Step {
	return runnertest.On(map[string]runnertest.Step{"cloud": runnertest.Answer("cloud answer")}, other)
}

func failsOn(fails map[string]runnertest.Step, answer string) runnertest.Step {
	return runnertest.On(fails, runnertest.Answer(answer))
}

func targets(r *runnertest.Runner) []string {
	var out []string
	for _, s := range r.Sessions() {
		if s.Target.Cloud {
			out = append(out, "cloud")
		} else {
			out = append(out, s.Target.Backend)
		}
	}
	return out
}

func lockFile(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "backend.lock")
}

// Every session carries the run's identity and its own target, limits and leg usage path; the
// cloud leg has a home only.
func TestCall_EachSessionCarriesTheRunAndItsOwnLeg(t *testing.T) {
	r := runnertest.New(cloudAnswers(runnertest.Fail(runner.BackendFault, "it did not work")))
	p, _ := newPool(r, Backend{Name: "a", Home: "ha", Endpoint: "engine-a.example.internal:8000", LoadProbeURLs: []string{"u"}})
	p.Limits = runner.Limits{Timeout: time.Minute, StallTimeout: time.Second, MaxTurns: 7, Liveness: "progress"}
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if err != nil || !res.UsedCloud || res.Response != "cloud answer" || res.LocalFailedReason != "backend-fault: it did not work" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	got := r.Sessions()
	if len(got) != 2 {
		t.Fatalf("sessions = %d, want 2", len(got))
	}
	local, cloud := got[0], got[1]
	if local.RunID != "run-1" || local.AgentKey != "watcher" || local.Prompt != "p" || !reflect.DeepEqual(local.Toolsets, []string{"t"}) ||
		!reflect.DeepEqual(local.Target, runner.Target{Backend: "a", Home: "ha", Endpoint: "engine-a.example.internal:8000", ProbeURLs: []string{"u"}}) ||
		local.UsagePath != "/u/run-1.json" || local.Limits != p.Limits {
		t.Errorf("local session = %+v", local)
	}
	if !reflect.DeepEqual(cloud.Target, runner.Target{Cloud: true, Home: "cloud-home"}) || cloud.UsagePath != "/u/run-1.leg2.json" || cloud.Limits != p.Limits || cloud.RunID != "run-1" {
		t.Errorf("cloud session = %+v", cloud)
	}
}

// A local answer ends the chain; the trail says so.
func TestCall_ALocalAnswerNeverStartsTheCloudLeg(t *testing.T) {
	r := runnertest.New(failsOn(map[string]runnertest.Step{"cloud": runnertest.Fail(runner.Internal, "the cloud leg ran")}, "local answer"))
	p, _ := newPool(r, Backend{Name: "a", Home: "ha", NeedsInterlock: true})
	p.Interlock = inference.NewInterlock(lockFile(t), 10*time.Millisecond)
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if err != nil || res.Response != "local answer" || res.UsedCloud || res.LocalAttempts != 1 || res.LocalFailedReason != "" || res.LocalBackendUsed != "a" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if want := []Attempt{{Backend: "a"}}; !reflect.DeepEqual(res.Attempts, want) {
		t.Errorf("attempts = %+v, want %+v", res.Attempts, want)
	}
}

// Two local backends: the second is tried before the cloud leg is.
func TestCall_FailsOverToTheNextLocalBackendBeforeTheCloud(t *testing.T) {
	r := runnertest.New(failsOn(map[string]runnertest.Step{
		"first": runnertest.Fail(runner.BackendFault, "first unreachable"),
		"cloud": runnertest.Fail(runner.Internal, "the cloud leg ran"),
	}, "second answer"))
	p, _ := newPool(r, Backend{Name: "first", Home: "h1"}, Backend{Name: "second", Home: "h2", NeedsInterlock: true})
	p.Interlock = inference.NewInterlock(lockFile(t), 10*time.Millisecond)
	p.PrimaryFirst = true
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if err != nil || res.UsedCloud || res.LocalBackendUsed != "second" || res.LocalAttempts != 2 || res.Response != "second answer" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if got := targets(r); !reflect.DeepEqual(got, []string{"first", "second"}) {
		t.Errorf("targets = %v", got)
	}
}

// A second local attempt is unconditional: even a failure that is not the backend's moves on to the
// next local backend (it costs nothing a cloud leg would).
func TestCall_EveryLocalFailureMovesToTheNextLocalBackend(t *testing.T) {
	r := runnertest.New(failsOn(map[string]runnertest.Step{"first": runnertest.Fail(runner.Internal, "a bad flag")}, "second answer"))
	p, _ := newPool(r, Backend{Name: "first"}, Backend{Name: "second"})
	p.PrimaryFirst = true
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if err != nil || res.LocalBackendUsed != "second" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

// Every class that is the backend's (or a capacity gap the cloud leg does not have) reaches the
// cloud; the trail keeps the local leg's class.
func TestCall_EveryAttributableClassReachesTheCloud(t *testing.T) {
	for _, c := range []runner.Class{runner.BackendFault, runner.Stalled, runner.TimeoutCeiling, runner.TurnFailed, runner.ContextExceeded, runner.ToolCallParse} {
		t.Run(c.String(), func(t *testing.T) {
			r := runnertest.New(cloudAnswers(runnertest.Fail(c, "the leg failed")))
			p, _ := newPool(r, Backend{Name: "a"})
			res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
			if err != nil || !res.UsedCloud || res.Response != "cloud answer" || res.LocalClass != c || res.CloudClass != runner.Internal {
				t.Fatalf("res = %+v, err = %v", res, err)
			}
		})
	}
}

// A failure that is not the backend's never reaches the cloud, whatever its text says: the pool reads
// classes, not words.
func TestCall_AnUnattributableFailureNeverStartsTheCloudLeg(t *testing.T) {
	for name, step := range map[string]runnertest.Step{
		"no class, text reading like an outage": func(context.Context, runner.Session) (*runner.Result, error) {
			return &runner.Result{}, errors.New("dial tcp: connection refused; context deadline exceeded; timed out; No route to host")
		},
		"killed externally": runnertest.Fail(runner.KilledExternally, "signal: killed"),
		"absent hint, no probe to confirm it": func(context.Context, runner.Session) (*runner.Result, error) {
			return &runner.Result{}, runner.MarkAbsent(errors.New("nothing answered"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := runnertest.New(cloudAnswers(step))
			p, _ := newPool(r, Backend{Name: "a"})
			res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
			if !errors.Is(err, ErrNotAttributable) || res.UsedCloud || res.LocalAttempts != 1 || res.LocalFailedReason == "" || len(r.Sessions()) != 1 {
				t.Fatalf("res = %+v, err = %v, sessions = %v", res, err, targets(r))
			}
		})
	}
}

// Every class in a leg's error decides, not only its outermost: a runner wraps what it saw first
// under what ended the session. The shapes are the ones a subprocess runner builds (a failed turn or
// a kill around the class its output showed).
func TestCall_DecidesOnEveryClassInALeg(t *testing.T) {
	nest := func(outer, inner runner.Class) runnertest.Step {
		return func(context.Context, runner.Session) (*runner.Result, error) {
			return &runner.Result{}, runner.Wrap(outer, runner.Wrap(inner, errors.New("the leg failed")))
		}
	}
	threeWindows := []Backend{{Name: "small", MaxContext: 8}, {Name: "mid", MaxContext: 16}, {Name: "big", MaxContext: 64}}
	for _, c := range []struct {
		name     string
		backends []Backend
		failing  string
		step     runnertest.Step
		want     []string
		wantErr  error
	}{
		{"a failed turn around the turn cap stops the chain", []Backend{{Name: "a"}, {Name: "b"}}, "a", nest(runner.TurnFailed, runner.TurnCap), []string{"a"}, ErrTurnCapStops},
		{"a failed turn around a parser rejection retries the backend", []Backend{{Name: "a"}, {Name: "b"}}, "a", nest(runner.TurnFailed, runner.ToolCallParse), []string{"a", "a", "a", "b"}, nil},
		{"a fault around a parser rejection retries the backend", []Backend{{Name: "a"}, {Name: "b"}}, "a", nest(runner.BackendFault, runner.ToolCallParse), []string{"a", "a", "a", "b"}, nil},
		{"a failed turn around a context exhaustion goes biggest first", threeWindows, "small", nest(runner.TurnFailed, runner.ContextExceeded), []string{"small", "big"}, nil},
		{"an external kill around a fault reaches the cloud", []Backend{{Name: "a"}}, "a", nest(runner.KilledExternally, runner.BackendFault), []string{"a", "cloud"}, nil},
		{"a failed turn around a spent budget stops the chain", []Backend{{Name: "a"}, {Name: "b"}}, "a", nest(runner.TurnFailed, runner.BudgetExhausted), []string{"a"}, ErrLimitStops},
		{"a fault around a resource limit stops the chain", []Backend{{Name: "a"}, {Name: "b"}}, "a", nest(runner.BackendFault, runner.ResourceLimit), []string{"a"}, ErrLimitStops},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := runnertest.New(runnertest.On(map[string]runnertest.Step{c.failing: c.step, "mid": runnertest.Fail(runner.Internal, "mid was tried")}, runnertest.Answer("answer")))
			p, _ := newPool(r, c.backends...)
			p.PrimaryFirst = true
			_, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
			if got := targets(r); !reflect.DeepEqual(got, c.want) {
				t.Errorf("targets = %v, want %v", got, c.want)
			}
			if (c.wantErr == nil && err != nil) || (c.wantErr != nil && !errors.Is(err, c.wantErr)) {
				t.Errorf("err = %v, want %v", err, c.wantErr)
			}
		})
	}
}

// The turn cap is a runaway: nothing else is tried.
func TestCall_TheTurnCapStopsTheChain(t *testing.T) {
	r := runnertest.New(runnertest.Fail(runner.TurnCap, "too many turns"))
	p, _ := newPool(r, Backend{Name: "a"}, Backend{Name: "b"})
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if !errors.Is(err, ErrTurnCapStops) || !errors.Is(err, runner.TurnCap) || len(r.Sessions()) != 1 || res.LocalClass != runner.TurnCap || res.UsedCloud {
		t.Fatalf("res = %+v, err = %v, sessions = %d", res, err, len(r.Sessions()))
	}
}

// A spent budget and a resource limit are the run's own (ADR-0051 decision 10): never retried on
// another backend or moved to the cloud, whatever the profile's locality.
func TestCall_ARunLimitStopsTheChain(t *testing.T) {
	for _, c := range []runner.Class{runner.BudgetExhausted, runner.ResourceLimit} {
		r := runnertest.New(runnertest.Fail(c, "the run's limit"))
		p, _ := newPool(r, Backend{Name: "a"}, Backend{Name: "b"})
		res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
		if !errors.Is(err, ErrLimitStops) || !errors.Is(err, c) || len(r.Sessions()) != 1 || res.LocalClass != c || res.UsedCloud {
			t.Fatalf("%s: res = %+v, err = %v, sessions = %d", c, res, err, len(r.Sessions()))
		}
	}
	// a limit around a concurrency refusal is the limit: no wait on the same backend
	r := runnertest.New(func(context.Context, runner.Session) (*runner.Result, error) {
		return &runner.Result{}, runner.Wrap(runner.ResourceLimit, runner.Wrap(runner.ConcurrencyLimited, errors.New("x")))
	})
	p, _ := newPool(r, Backend{Name: "a"})
	if _, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, ""); !errors.Is(err, ErrLimitStops) || len(r.Sessions()) != 1 {
		t.Fatalf("err = %v, sessions = %d", err, len(r.Sessions()))
	}
}

// A context-exhausted backend sends the rest biggest window first: "medium" is never tried.
func TestCall_ContextExceededTriesTheBiggestRemainingWindowNext(t *testing.T) {
	r := runnertest.New(failsOn(map[string]runnertest.Step{
		"small":  runnertest.Fail(runner.ContextExceeded, "no room"),
		"medium": runnertest.Fail(runner.Internal, "medium was tried"),
		"cloud":  runnertest.Fail(runner.Internal, "the cloud leg ran"),
	}, "big answer"))
	backends := []Backend{{Name: "small", MaxContext: 43690}, {Name: "medium", MaxContext: 65536}, {Name: "big", MaxContext: 131072}}
	p, _ := newPool(r, backends...)
	p.PrimaryFirst = true
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if err != nil || res.LocalBackendUsed != "big" || res.LocalAttempts != 2 || res.UsedCloud {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if !reflect.DeepEqual(p.Backends, backends) {
		t.Errorf("the reorder leaked into the pool's own backends: %v", p.Backends)
	}
}

// A context exhausted on every local backend is a capacity gap the cloud leg covers.
func TestCall_ContextExceededEverywhereFallsBackToTheCloud(t *testing.T) {
	r := runnertest.New(cloudAnswers(runnertest.Fail(runner.ContextExceeded, "no room")))
	p, _ := newPool(r, Backend{Name: "a", MaxContext: 131072}, Backend{Name: "b", MaxContext: 65536})
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if err != nil || !res.UsedCloud || res.LocalAttempts != 2 {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

// A clean exit whose answer reports a failure is that failure: an answer check's ContextExceeded
// escalates to the bigger backend like the same failure from the session would.
func TestCall_AnAnswerCheckFailureEscalatesLikeTheSameFailure(t *testing.T) {
	r := runnertest.New(failsOn(map[string]runnertest.Step{
		"small": runnertest.Answer("cannot compress further"),
		"cloud": runnertest.Fail(runner.Internal, "the cloud leg ran"),
	}, "big answer"))
	r.AnswerCheck = func(resp string) error {
		if resp == "cannot compress further" {
			return runner.Wrap(runner.ContextExceeded, errors.New("the answer reports: "+resp))
		}
		return nil
	}
	p, _ := newPool(r, Backend{Name: "small", MaxContext: 43690}, Backend{Name: "big", MaxContext: 131072})
	p.PrimaryFirst = true
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if err != nil || res.LocalBackendUsed != "big" || res.LocalAttempts != 2 || res.Response != "big answer" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if res.Attempts[0].Class != runner.ContextExceeded || !res.Attempts[0].Failed {
		t.Errorf("attempts = %+v", res.Attempts)
	}
}

// A clean exit that reports its own failure moves to the next backend, and does not count as an
// answer.
func TestCall_AnAnswerCheckFailureMovesToTheNextBackend(t *testing.T) {
	r := runnertest.New(failsOn(map[string]runnertest.Step{"first": runnertest.Answer("the call failed after 3 retries")}, "second answer"))
	r.AnswerCheck = func(resp string) error {
		if strings.HasPrefix(resp, "the call failed") {
			return runner.Wrap(runner.BackendFault, errors.New(resp))
		}
		return nil
	}
	p, _ := newPool(r, Backend{Name: "first"}, Backend{Name: "second"})
	p.PrimaryFirst = true
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if err != nil || res.LocalBackendUsed != "second" || res.LocalAttempts != 2 || res.Response != "second answer" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

// The cloud leg's answer is the job's: it is never answer-checked.
func TestCall_TheCloudAnswerIsNeverChecked(t *testing.T) {
	r := runnertest.New(runnertest.Answer("compression gave up"))
	r.AnswerCheck = func(resp string) error { return runner.Wrap(runner.ContextExceeded, errors.New(resp)) }
	p, _ := newPool(r, Backend{Name: "a"})
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if err != nil || !res.UsedCloud || res.Response != "compression gave up" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

// An intermittent tool-call parser rejection is asked again on the same backend.
func TestCall_AnIntermittentToolCallParseIsRetriedOnTheSameBackend(t *testing.T) {
	r := runnertest.New(runnertest.Fail(runner.ToolCallParse, "parser said no"), runnertest.Answer("local answer"))
	p, _ := newPool(r, Backend{Name: "a"}, Backend{Name: "b"})
	p.PrimaryFirst = true
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if err != nil || res.UsedCloud || res.Response != "local answer" || res.LocalBackendUsed != "a" || res.LocalAttempts != 2 {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if got := r.Sessions(); got[0].UsagePath != "/u/run-1.json" || got[1].UsagePath != "/u/run-1.leg2.json" {
		t.Errorf("the retry shares its leg's usage path: %q, %q", got[0].UsagePath, got[1].UsagePath)
	}
}

// A deterministic one exhausts the same-backend retries, then reaches the cloud.
func TestCall_ADeterministicToolCallParseExhaustsItsRetriesThenReachesTheCloud(t *testing.T) {
	r := runnertest.New(cloudAnswers(runnertest.Fail(runner.ToolCallParse, "parser said no")))
	p, _ := newPool(r, Backend{Name: "a"})
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if err != nil || !res.UsedCloud || res.Response != "cloud answer" || res.LocalAttempts != 1+sameBackendRetries {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

// A total failure keeps the trail, each leg classified on its own before the legs' errors are
// joined: the joined error's ClassOf is the local leg's, so the cloud leg's class is read from the
// result.
func TestCall_ATotalFailureKeepsTheTrailAndEachLegsClass(t *testing.T) {
	r := runnertest.New(runnertest.On(map[string]runnertest.Step{"cloud": runnertest.Fail(runner.TimeoutCeiling, "cloud ceiling")},
		runnertest.Fail(runner.BackendFault, "connection refused")))
	p, _ := newPool(r, Backend{Name: "a"})
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if !errors.Is(err, ErrCloudFailed) || res == nil || !res.UsedCloud || res.LocalAttempts != 1 || res.LocalFailedReason != "backend-fault: connection refused" || res.LocalFailedDetail != "connection refused" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if res.LocalClass != runner.BackendFault || res.CloudClass != runner.TimeoutCeiling {
		t.Errorf("classes = local %s, cloud %s", res.LocalClass, res.CloudClass)
	}
	if !errors.Is(err, runner.BackendFault) || !errors.Is(err, runner.TimeoutCeiling) {
		t.Errorf("the joined error hides a leg's class: %v", err)
	}
	if runner.ClassOf(err) != runner.BackendFault {
		t.Errorf("ClassOf(joined) = %s: the documented pitfall moved", runner.ClassOf(err))
	}
	want := []Attempt{{Backend: "a", Failed: true, Class: runner.BackendFault}, {Cloud: true, Failed: true, Class: runner.TimeoutCeiling}}
	if !reflect.DeepEqual(res.Attempts, want) {
		t.Errorf("attempts = %+v", res.Attempts)
	}
}

// A local-only profile never reaches the cloud, and still answers locally.
func TestCall_LocalOnlyNeverStartsTheCloudLeg(t *testing.T) {
	t.Run("fails", func(t *testing.T) {
		r := runnertest.New(cloudAnswers(runnertest.Fail(runner.BackendFault, "local unreachable")))
		p, _ := newPool(r, Backend{Name: "a"})
		res, err := p.Call(context.Background(), session("run-1"), LocalOnly, noAffinity, "")
		if !errors.Is(err, ErrLocalOnly) || !errors.Is(err, runner.BackendFault) || res.UsedCloud || res.LocalAttempts != 1 || res.LocalFailedReason == "" || len(r.Sessions()) != 1 {
			t.Fatalf("res = %+v, err = %v", res, err)
		}
	})
	t.Run("answers", func(t *testing.T) {
		r := runnertest.New(runnertest.Answer("local answer"))
		p, _ := newPool(r, Backend{Name: "a"})
		res, err := p.Call(context.Background(), session("run-1"), LocalOnly, noAffinity, "")
		if err != nil || res.Response != "local answer" || res.UsedCloud {
			t.Fatalf("res = %+v, err = %v", res, err)
		}
	})
}

// No cloud home: there is no cloud leg, and the failure says so.
func TestCall_WithoutACloudHomeThereIsNoCloudLeg(t *testing.T) {
	r := runnertest.New(runnertest.Fail(runner.BackendFault, "local unreachable"))
	p, _ := newPool(r, Backend{Name: "a"})
	p.CloudHome = ""
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if !errors.Is(err, ErrNoCloudBackend) || res.UsedCloud || len(r.Sessions()) != 1 {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

// An affinity no backend satisfies is a capacity gap: a named error for a local-only job, the cloud
// leg for any other.
func TestCall_AnAffinityNoBackendSatisfies(t *testing.T) {
	r := runnertest.New(cloudAnswers(runnertest.Fail(runner.Internal, "a local backend was tried")))
	p, _ := newPool(r, Backend{Name: "a", Tags: []string{"general"}, MaxContext: 131072})
	_, err := p.Call(context.Background(), session("run-1"), LocalOnly, Affinity{RequireTags: []string{"special"}}, "")
	if !errors.Is(err, ErrNoLocalCapacity) || !strings.Contains(err.Error(), "excluded every configured local backend") || len(r.Sessions()) != 0 {
		t.Fatalf("local-only: err = %v, sessions = %v", err, targets(r))
	}
	res, err := p.Call(context.Background(), session("run-2"), CloudFallback, Affinity{MinContext: 260000}, "")
	if err != nil || !res.UsedCloud || res.Response != "cloud answer" || !strings.Contains(res.LocalFailedReason, "excluded every configured local backend") || res.LocalAttempts != 0 {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

// Only eligible backends are ever tried.
func TestCall_AffinityRoutesOnlyToEligibleBackends(t *testing.T) {
	r := runnertest.New(failsOn(map[string]runnertest.Step{"a": runnertest.Fail(runner.Internal, "a was tried")}, "answer from b"))
	p, _ := newPool(r, Backend{Name: "a", Tags: []string{"general"}}, Backend{Name: "b", Tags: []string{"special"}})
	for i := 0; i < 10; i++ {
		res, err := p.Call(context.Background(), session("run"), LocalOnly, Affinity{RequireTags: []string{"special"}}, "")
		if err != nil || res.LocalBackendUsed != "b" {
			t.Fatalf("call %d: res = %+v, err = %v", i, res, err)
		}
	}
}

// Equal weights share real calls.
func TestCall_EqualWeightsShareRealCalls(t *testing.T) {
	p, _ := newPool(nil, Backend{Name: "a", Weight: 1}, Backend{Name: "b", Weight: 1})
	used := map[string]int{}
	for i := 0; i < 10; i++ {
		res, err := p.Call(context.Background(), session("run"), CloudFallback, noAffinity, "")
		if err != nil {
			t.Fatal(err)
		}
		used[res.LocalBackendUsed]++
	}
	if used["a"] != 5 || used["b"] != 5 {
		t.Errorf("used = %v, want 5 and 5", used)
	}
}

// The reserved backend goes first, its slot counted once (at reservation), and the round-robin does
// not move for it.
func TestCall_TheReservedBackendGoesFirstAndIsNotCountedTwice(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	r := runnertest.New(func(ctx context.Context, s runner.Session) (*runner.Result, error) {
		started <- struct{}{}
		return runnertest.Block(release, "ok", nil)(ctx, s)
	})
	p, _ := newPool(r, Backend{Name: "a", Weight: 1}, Backend{Name: "b", Weight: 1})
	ctx := context.Background()
	name, ok := p.Reserve(ctx, noAffinity, "run-1", "")
	if !ok || name != "a" {
		t.Fatalf("reserve = %q, %v", name, ok)
	}
	done := make(chan *Result)
	go func() {
		res, _ := p.Call(ctx, session("run-1"), CloudFallback, noAffinity, name)
		done <- res
	}()
	<-started
	if n := p.InFlight("a"); n != 1 {
		t.Errorf("in flight on a = %d while its reserved attempt runs, want 1", n)
	}
	close(release)
	if res := <-done; res.LocalBackendUsed != "a" {
		t.Fatalf("res = %+v", res)
	}
	p.Release(name, "run-1")
	if n := p.InFlight("a"); n != 0 {
		t.Errorf("in flight on a = %d after release, want 0", n)
	}
	// One pick only for that dispatch (at Reserve): the next fresh pick goes to b.
	if got := p.selectOrder(ctx, p.Backends); got[0].Name != "b" {
		t.Errorf("the next pick = %s, want b (the round-robin advanced twice)", got[0].Name)
	}
}

// The interlock is held for the whole local attempt: a holder elsewhere keeps the attempt from
// starting, and while the session runs nobody else can take the lock.
func TestCall_HoldsTheInterlockForTheWholeLocalAttempt(t *testing.T) {
	path := lockFile(t)
	other := inference.NewInterlock(path, 10*time.Millisecond)
	held, err := other.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var duringSession error
	r := runnertest.New(func(ctx context.Context, s runner.Session) (*runner.Result, error) {
		wctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		h, err := other.Acquire(wctx)
		if err == nil {
			_ = h.Release()
		}
		duringSession = err
		return &runner.Result{Response: "local answer"}, nil
	})
	p, _ := newPool(r, Backend{Name: "a", NeedsInterlock: true})
	p.Interlock = inference.NewInterlock(path, 10*time.Millisecond)
	done := make(chan struct{})
	go func() {
		_, _ = p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("the attempt ran while another holder had the lock")
	case <-time.After(200 * time.Millisecond):
	}
	if n := len(r.Sessions()); n != 0 {
		t.Fatalf("%d sessions started under another holder's lock", n)
	}
	_ = held.Release()
	<-done
	if !errors.Is(duringSession, inference.ErrWaitEnded) {
		t.Errorf("the lock was free during the session: %v", duringSession)
	}
}

// A wait for the interlock past the pool's bound is the backend's fault (busy): the chain moves on,
// here to the cloud, in bounded time.
func TestCall_AnInterlockWaitPastItsBoundIsABackendFault(t *testing.T) {
	path := lockFile(t)
	held, err := inference.NewInterlock(path, 10*time.Millisecond).Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	r := runnertest.New(cloudAnswers(runnertest.Answer("local answer")))
	p, _ := newPool(r, Backend{Name: "a", NeedsInterlock: true})
	p.Interlock = inference.NewInterlock(path, 10*time.Millisecond)
	p.InterlockWait = 150 * time.Millisecond
	start := time.Now()
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if err != nil || !res.UsedCloud || res.Response != "cloud answer" || res.LocalClass != runner.BackendFault {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if !strings.Contains(res.LocalFailedReason, "interlock") || time.Since(start) > 5*time.Second {
		t.Errorf("reason %q after %v", res.LocalFailedReason, time.Since(start))
	}
}

// The same wait ended by the job (a cancel or its deadline) is the job's, not the backend's: no
// cloud leg, and the chain reports the job deadline.
func TestCall_AnInterlockWaitEndedByTheJobIsNotABackendFault(t *testing.T) {
	path := lockFile(t)
	held, err := inference.NewInterlock(path, 10*time.Millisecond).Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	r := runnertest.New(cloudAnswers(runnertest.Answer("local answer")))
	p, _ := newPool(r, Backend{Name: "a", NeedsInterlock: true})
	p.Interlock = inference.NewInterlock(path, 10*time.Millisecond)
	p.InterlockWait = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	res, err := p.Call(ctx, session("run-1"), CloudFallback, noAffinity, "")
	if !errors.Is(err, ErrJobDeadline) || res.UsedCloud || len(r.Sessions()) != 0 {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if res.Attempts[0].Class != runner.KilledByController {
		t.Errorf("the wait's class = %s, want killed-by-controller", res.Attempts[0].Class)
	}
}

// A lock file the interlock refuses is the site's configuration, not the backend: unclassified.
func TestCall_ARefusedLockFileIsNotABackendFault(t *testing.T) {
	r := runnertest.New(cloudAnswers(runnertest.Answer("local answer")))
	p, _ := newPool(r, Backend{Name: "a", NeedsInterlock: true})
	p.Interlock = inference.NewInterlock("relative/lock", 10*time.Millisecond)
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if !errors.Is(err, ErrNotAttributable) || res.LocalClass != runner.Internal {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

// The job's limit bounds the whole chain, not each attempt: once spent, no further leg starts, the
// cloud leg included.
func TestCall_TheJobLimitBoundsTheWholeChain(t *testing.T) {
	never := make(chan struct{})
	r := runnertest.New(runnertest.Block(never, "", nil))
	p, _ := newPool(r, Backend{Name: "a"}, Backend{Name: "b"})
	p.JobLimit = 150 * time.Millisecond
	start := time.Now()
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if !errors.Is(err, ErrJobDeadline) || res == nil || res.UsedCloud {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if got := targets(r); len(got) != 1 {
		t.Errorf("legs started after the job limit: %v", got)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("the chain took %v", time.Since(start))
	}
	if p.JobTimeout() != p.JobLimit {
		t.Error("JobTimeout is not the job limit")
	}
}

// Every running attempt counts in flight, and none leaks.
func TestCall_CountsEveryRunningAttemptInFlight(t *testing.T) {
	release := make(chan struct{})
	var started sync.WaitGroup
	const n = 5
	started.Add(n)
	r := runnertest.New(func(ctx context.Context, s runner.Session) (*runner.Result, error) {
		started.Done()
		return runnertest.Block(release, "ok", nil)(ctx, s)
	})
	p, _ := newPool(r, Backend{Name: "slow"})
	var done sync.WaitGroup
	for i := 0; i < n; i++ {
		done.Add(1)
		go func() {
			defer done.Done()
			_, _ = p.Call(context.Background(), session("run"), LocalOnly, noAffinity, "")
		}()
	}
	started.Wait()
	if got := p.InFlight("slow"); got != n {
		t.Errorf("in flight = %d with %d sessions running", got, n)
	}
	close(release)
	done.Wait()
	if got := p.InFlight("slow"); got != 0 {
		t.Errorf("in flight = %d after every call returned", got)
	}
}

// A cancelled session ends its attempt (the seam's contract), and the pool's count with it.
func TestCall_ACancelledJobReleasesItsAttempt(t *testing.T) {
	killed := make(chan runner.Session, 1)
	r := runnertest.New(runnertest.Block(make(chan struct{}), "", func(s runner.Session) { killed <- s }))
	p, _ := newPool(r, Backend{Name: "a"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() {
		_, err := p.Call(ctx, session("run-1"), CloudFallback, noAffinity, "")
		done <- err
	}()
	for len(r.Sessions()) == 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, ErrJobDeadline) {
		t.Errorf("err = %v", err)
	}
	if s := <-killed; s.Target.Backend != "a" {
		t.Errorf("killed %+v", s.Target)
	}
	if n := p.InFlight("a"); n != 0 {
		t.Errorf("in flight = %d after the cancel", n)
	}
}

func TestCall_WithoutARunnerIsAnErrorNotAPanic(t *testing.T) {
	res, err := (&Policy{Backends: []Backend{{Name: "a"}}}).Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if err == nil || res == nil {
		t.Fatalf("res = %v, err = %v", res, err)
	}
}

// An order emptied by drains and leases ran nothing: the chain names that, never an empty cause.
func TestCall_NothingAttemptableIsNamed(t *testing.T) {
	r := runnertest.New(cloudAnswers(runnertest.Answer("local answer")))
	p, _ := newPool(r, Backend{Name: "a"})
	if _, err := p.SetDrained("a", true); err != nil {
		t.Fatal(err)
	}
	res, err := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if !errors.Is(err, ErrNoAttemptableBackend) || res.UsedCloud || res.LocalAttempts != 0 {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

func TestLegUsagePath(t *testing.T) {
	for _, c := range []struct {
		base string
		n    int
		want string
	}{{"/u/r.json", 1, "/u/r.json"}, {"/u/r.json", 2, "/u/r.leg2.json"}, {"/u/r", 3, "/u/r.leg3.json"}, {"", 2, ""}} {
		if got := LegUsagePath(c.base, c.n); got != c.want {
			t.Errorf("LegUsagePath(%q, %d) = %q, want %q", c.base, c.n, got, c.want)
		}
	}
}

func TestRunLabel(t *testing.T) {
	if runLabel("") != "-" || runLabel("abc") != "abc" {
		t.Error("runLabel")
	}
}

// A program that ends badly says why in its last lines: the reason keeps them.
func TestCall_TheFailureReasonKeepsTheEndOfTheText(t *testing.T) {
	text := "exec runner: exit status 1: " + strings.Repeat("INFO a request was answered\n", 40) + "ValueError: no forecast to grade é"
	r := runnertest.New(runnertest.Fail(runner.TurnFailed, text))
	p, _ := newPool(r, Backend{Name: "a"})
	p.CloudHome = ""
	res, _ := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if !strings.HasPrefix(res.LocalFailedReason, "turn-failed: exec runner: exit status 1: ") || !strings.HasSuffix(res.LocalFailedReason, "ValueError: no forecast to grade é") {
		t.Errorf("reason = %q", res.LocalFailedReason)
	}
	for n := 1; n < len("ééééé"); n++ {
		if got := bothEnds("ééééé", n); !utf8.ValidString(got) {
			t.Errorf("bothEnds(%d) cut a character: %q", n, got)
		}
	}
}

// A failure's text can quote a session's output: the reason and the log carry its class and a
// bounded excerpt, the whole text only the detail.
func TestCall_TheFailureReasonAndTheLogAreBounded(t *testing.T) {
	long := "the model said: " + strings.Repeat("x", 10000)
	r := runnertest.New(runnertest.Fail(runner.TurnFailed, long))
	p, _ := newPool(r, Backend{Name: "a"})
	p.CloudHome = ""
	var mu sync.Mutex
	var lines []string
	p.Log = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	res, _ := p.Call(context.Background(), session("run-1"), CloudFallback, noAffinity, "")
	if !strings.HasPrefix(res.LocalFailedReason, "turn-failed: the model said: ") || len(res.LocalFailedReason) > len("turn-failed: ")+reasonMaxBytes+len(" ...[truncated]") {
		t.Errorf("reason (%d bytes) = %.80q", len(res.LocalFailedReason), res.LocalFailedReason)
	}
	if res.LocalFailedDetail != long {
		t.Errorf("the detail lost the text (%d bytes)", len(res.LocalFailedDetail))
	}
	for _, l := range lines {
		if len(l) > 2*reasonMaxBytes {
			t.Errorf("a log line of %d bytes: %.80q", len(l), l)
		}
	}
}

// A local-only call never gives the runner a cloud target, whatever the local failure, and the
// zero locality is local-only.
func TestCall_ALocalOnlyCallNeverReachesTheCloud(t *testing.T) {
	var zero Locality
	if zero != LocalOnly || LocalityOf(true) != LocalOnly || LocalityOf(false) != CloudFallback {
		t.Fatalf("zero = %s, LocalityOf(true) = %s, LocalityOf(false) = %s", zero, LocalityOf(true), LocalityOf(false))
	}
	classes := []runner.Class{runner.Internal, runner.BackendFault, runner.ContextExceeded, runner.ToolCallParse, runner.Stalled,
		runner.TimeoutCeiling, runner.TurnFailed, runner.KilledExternally}
	for _, c := range classes {
		for _, affinity := range []Affinity{{}, {RequireTags: []string{"none"}}} {
			r := runnertest.New(runnertest.Fail(c, "local failed"))
			p, _ := newPool(r, Backend{Name: "a", HealthURL: "u"}, Backend{Name: "b"})
			_, err := p.Call(context.Background(), session("run-1"), zero, affinity, "")
			for _, s := range r.Sessions() {
				if s.Target.Cloud {
					t.Fatalf("%s, affinity %+v: a local-only call reached the cloud", c, affinity)
				}
			}
			if !errors.Is(err, ErrLocalOnly) {
				t.Errorf("%s, affinity %+v: err = %v", c, affinity, err)
			}
		}
	}
	p, _ := newPool(runnertest.New(), Backend{Name: "a", HealthURL: "u"})
	p.setHealth("a", false, "probe_failed", nil, "test")
	if _, err := p.Call(context.Background(), session("run-2"), LocalOnly, noAffinity, ""); !errors.Is(err, ErrLocalOnly) || !IsBackendDown(err) {
		t.Errorf("every backend down, local-only: %v", err)
	}
}

// A fallover attempts a backend only when it has a free slot at its max_concurrent: another run's
// reservation filling it means it is skipped, never overfilled. An unreserved chain is held to
// the same cap on every backend.
func TestCall_FalloverNeverOverfillsAFullBackend(t *testing.T) {
	r := runnertest.New(runnertest.On(map[string]runnertest.Step{"a": runnertest.Fail(runner.BackendFault, "reset")}, runnertest.Answer("b")))
	p, _ := newPool(r, Backend{Name: "a", MaxConcurrent: 1}, Backend{Name: "b", MaxConcurrent: 1})
	p.PrimaryFirst = true
	ctx := context.Background()
	if got, ok := p.Reserve(ctx, Affinity{}, "run-1", "watcher"); !ok || got != "a" {
		t.Fatalf("reserve run-1 = %q %v", got, ok)
	}
	if got, ok := p.Reserve(ctx, Affinity{}, "other", "watcher"); !ok || got != "b" {
		t.Fatalf("reserve other = %q %v", got, ok)
	}
	res, err := p.Call(ctx, session("run-1"), LocalOnly, Affinity{}, "a")
	if err == nil || len(r.Sessions()) != 1 || r.Sessions()[0].Target.Backend != "a" || res.LocalAttempts != 1 {
		t.Fatalf("Call = %v, sessions %+v: the full backend b was attempted", err, r.Sessions())
	}
	if p.InFlight("b") != 1 || p.InFlight("a") != 1 {
		t.Fatalf("in flight a=%d b=%d: a slot leaked", p.InFlight("a"), p.InFlight("b"))
	}
	p.Release("b", "other")
	if _, err := p.Call(ctx, session("run-2"), LocalOnly, Affinity{}, ""); err != nil {
		t.Fatalf("an unreserved call with b free = %v", err)
	}
	if n := len(r.Sessions()); n != 2 || r.Sessions()[1].Target.Backend != "b" {
		t.Fatalf("sessions = %+v", r.Sessions())
	}
	if p.InFlight("b") != 0 {
		t.Fatalf("the unreserved attempt's slot was not given back: %d", p.InFlight("b"))
	}
	p.Release("a", "run-1")
	if p.InFlight("a") != 0 {
		t.Fatalf("a = %d", p.InFlight("a"))
	}
}

// A backend leased to another run while an earlier attempt of the chain ran is not attempted by
// the fallover.
func TestCall_FalloverSkipsABackendLeasedMeanwhile(t *testing.T) {
	var p *Policy
	r := runnertest.New(runnertest.On(map[string]runnertest.Step{
		"a": func(ctx context.Context, s runner.Session) (*runner.Result, error) {
			if got, ok := p.ReserveExclusive(ctx, Affinity{RequireTags: []string{"solo"}}, "other"); !ok || got != "b" {
				return nil, fmt.Errorf("the lease = %q %v", got, ok)
			}
			return &runner.Result{}, runner.Wrap(runner.BackendFault, errors.New("reset"))
		},
	}, runnertest.Answer("b")))
	p, _ = newPool(r, Backend{Name: "a"}, Backend{Name: "b", Tags: []string{"solo"}})
	p.PrimaryFirst = true
	if _, err := p.Call(context.Background(), session("run-1"), LocalOnly, Affinity{}, ""); err == nil {
		t.Fatal("the chain answered from a backend leased to another run")
	}
	for _, s := range r.Sessions() {
		if s.Target.Backend == "b" {
			t.Fatal("the fallover attempted a backend leased to another run since the chain began")
		}
	}
}

func TestCall_FalloverRespectsProbeCapacity(t *testing.T) {
	r := runnertest.New(
		runnertest.Fail(runner.BackendFault, "offline"),
		runnertest.Answer("cloud answer"),
	)
	p, _ := newPool(r,
		Backend{Name: "first", MaxConcurrent: 1},
		Backend{Name: "busy", MaxConcurrent: 1, LoadProbeURLs: []string{"https://host-a.example.test/metrics"}},
	)
	p.LoadMetrics = testLoadMetrics
	p.probes = map[string]*probeEntry{
		"https://host-a.example.test/metrics": {
			at: p.clock(), samples: []scrape.Sample{{Name: "engine:requests_running", Value: 1}},
		},
	}
	p.PrimaryFirst = true
	res, err := p.Call(context.Background(), session("run-fallover"), CloudFallback, noAffinity, "")
	if err != nil || !res.UsedCloud {
		t.Fatalf("Call = %+v, %v", res, err)
	}
	for _, got := range targets(r) {
		if got == "busy" {
			t.Fatal("fallover attempted a backend at its probe-reported capacity")
		}
	}
}

func TestCall_ReleasesReservationBeforeCloudFallback(t *testing.T) {
	var p *Policy
	r := runnertest.New(
		runnertest.Fail(runner.BackendFault, "offline"),
		func(context.Context, runner.Session) (*runner.Result, error) {
			if got := p.InFlight("a"); got != 0 {
				return nil, fmt.Errorf("reserved slot still held during cloud call: %d", got)
			}
			if p.exclusivelyBlocked("a", "run-cloud") {
				return nil, errors.New("exclusive lease still held during cloud call")
			}
			return &runner.Result{Response: "cloud"}, nil
		},
	)
	p, _ = newPool(r, Backend{Name: "a", MaxContext: 1 << 20, MaxConcurrent: 1})
	if _, ok := p.ReserveExclusive(context.Background(), exclusiveBig, "run-cloud"); !ok {
		t.Fatal("exclusive reservation failed")
	}
	if _, err := p.Call(context.Background(), session("run-cloud"), CloudFallback, exclusiveBig, "a"); err != nil {
		t.Fatalf("Call = %v", err)
	}
}

// Once the halt check holds, no further session starts: not a local retry, not the next backend,
// not the cloud leg.
func TestCall_AHaltStartsNoFurtherSession(t *testing.T) {
	for name, tc := range map[string]struct {
		backends []Backend
		class    runner.Class
		after    int // the sessions that end before the check holds
	}{
		"before the first":        {[]Backend{{Name: "a"}}, runner.BackendFault, 0},
		"before the cloud leg":    {[]Backend{{Name: "a"}}, runner.BackendFault, 1},
		"before the next backend": {[]Backend{{Name: "a"}, {Name: "b"}}, runner.BackendFault, 1},
		"before a parser retry":   {[]Backend{{Name: "a"}}, runner.ToolCallParse, 1},
	} {
		t.Run(name, func(t *testing.T) {
			r := runnertest.New(cloudAnswers(runnertest.Fail(tc.class, "x")))
			p, _ := newPool(r, tc.backends...)
			p.PrimaryFirst = true
			ctx := WithHalt(context.Background(), func() bool { return len(r.Sessions()) >= tc.after })
			res, err := p.Call(ctx, session("run-1"), CloudFallback, noAffinity, "")
			if !errors.Is(err, ErrStopped) || res.UsedCloud || len(r.Sessions()) != tc.after {
				t.Fatalf("res = %+v, err = %v, %d sessions", res, err, len(r.Sessions()))
			}
			for _, b := range tc.backends {
				if n := p.InFlight(b.Name); n != 0 {
					t.Errorf("%s keeps %d slots", b.Name, n)
				}
			}
		})
	}
}
