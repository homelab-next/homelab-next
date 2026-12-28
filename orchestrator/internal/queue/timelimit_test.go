// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner/runnertest"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
	"github.com/homelab-next/homelab-next/orchestrator/internal/trace"
)

func TestAProfilesTimeLimitOnlyShortensTheJobs(t *testing.T) {
	for _, c := range []struct {
		name, extra string
		min, max    time.Duration
	}{
		{"no key", "", 59 * time.Minute, time.Hour},
		{"shorter", "max_runtime_s: 900\n", 899 * time.Second, 900 * time.Second},
		{"longer than the controller's", "max_runtime_s: 7200\n", 59 * time.Minute, time.Hour},
	} {
		r := newRig(t, rigOptions{jobLimit: time.Hour, profiles: map[string]string{defaultProfile: c.extra}})
		r.submit("run-1", defaultProfile)
		p, err := r.sch.resolve(defaultProfile)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := r.sch.runLimit(r.job("run-1"), p); got < c.min || got > c.max {
			t.Errorf("%s: %s, want %s to %s", c.name, got, c.min, c.max)
		}
	}
}

// The limit is one for the whole chain: a second attempt's session ends when the first's would
// have, and no attempt of a profile gets a fresh one.
func TestASecondAttemptGetsOnlyTheRestOfTheProfilesTimeLimit(t *testing.T) {
	var ends []time.Time
	step := func(ctx context.Context, _ runner.Session) (*runner.Result, error) {
		end, _ := ctx.Deadline()
		ends = append(ends, end)
		return &runner.Result{}, runner.TurnFailed
	}
	r := newRig(t, rigOptions{runner: runnertest.New(step, step), jobLimit: time.Hour,
		profiles: map[string]string{defaultProfile: "max_runtime_s: 900\nmax_attempts: 2\n"}})
	r.submit("run-1", defaultProfile)
	start := time.Now()
	r.tick()
	if len(ends) != 2 || !ends[0].Equal(ends[1]) || ends[0].After(start.Add(901*time.Second)) {
		t.Fatalf("the sessions end at %v, started %v", ends, start)
	}
	if j := r.job("run-1"); j.Deadline == nil {
		t.Fatal("the end is not stored: a run that goes back to the queue would get a new limit")
	}
}

func TestTheProfilesTimeLimitEndsTheJobAndIsNamed(t *testing.T) {
	release := make(chan struct{})
	run := runnertest.New(runnertest.Block(release, "late", nil))
	r := newRig(t, rigOptions{runner: run, jobLimit: time.Hour,
		profiles: map[string]string{defaultProfile: "max_runtime_s: 1\nmax_attempts: 3\n"}})
	r.submit("run-1", defaultProfile)
	r.tick()
	j := r.job("run-1")
	if j.State != store.StateFailed || j.FailureClass != store.FailureDeadline || len(run.Sessions()) != 1 {
		t.Fatalf("%s %s, %d sessions", j.State, j.FailureClass, len(run.Sessions()))
	}
	if want := "deadline: the profile's max_runtime_s of 1 seconds: "; !strings.HasPrefix(j.LocalFailedReason, want) {
		t.Fatalf("reason %q, want it to start %q", j.LocalFailedReason, want)
	}
	if queued, err := r.st.ListForAdmission(store.StateQueued); err != nil || len(queued) != 0 {
		t.Fatalf("retried: %v %v", queued, err)
	}
	r.pool.balanced(t)
}

// The controller's limit ends a job as it did: its reason names no profile.
func TestTheControllersTimeLimitIsNotNamedAsTheProfiles(t *testing.T) {
	release := make(chan struct{})
	r := newRig(t, rigOptions{runner: runnertest.New(runnertest.Block(release, "late", nil)), jobLimit: 50 * time.Millisecond,
		profiles: map[string]string{defaultProfile: "max_runtime_s: 900\n"}})
	r.submit("run-1", defaultProfile)
	r.tick()
	j := r.job("run-1")
	if j.FailureClass != store.FailureDeadline || strings.Contains(j.LocalFailedReason, "max_runtime_s") {
		t.Fatalf("%s %q", j.FailureClass, j.LocalFailedReason)
	}
}

func TestTheRunTokensRuntimeIsNeverOverTheProfilesTimeLimit(t *testing.T) {
	for _, c := range []struct {
		name, key string
		jobLimit  time.Duration
		want      int64
	}{
		{"the profile's own", "max_runtime_s: 300\n", time.Hour, 300},
		{"the controller's", "max_runtime_s: 900\n", time.Minute, 60},
	} {
		src := tokenSource(t)
		var token string
		run := runnertest.New(func(_ context.Context, sess runner.Session) (*runner.Result, error) {
			v, err := src.RunToken(sess.RunID, sess.RunTokens[0])
			token = string(v)
			return &runner.Result{Response: "ok", Usage: map[string]any{}}, err
		})
		r := newRig(t, rigOptions{runner: run, jobLimit: c.jobLimit, profiles: map[string]string{defaultProfile: budgeted + c.key},
			tweak: func(cfg *Config) { cfg.Tokens = src }})
		j := r.submit("run-1", defaultProfile)
		r.tick()
		key, err := trace.NewKey([]byte("NEW " + testKey))
		if err != nil {
			t.Fatal(err)
		}
		claims, err := trace.VerifyRunToken(token, trace.Verification{Keys: map[string]trace.Key{"k2": key},
			Audience: trace.AudienceGateway, Now: time.Now(), TraceID: j.TraceID, KeyAlias: "watcher"})
		if err != nil {
			t.Fatal(err)
		}
		if claims.Budgets.MaxRuntimeS != c.want {
			t.Errorf("%s: the token carries %d seconds, want %d", c.name, claims.Budgets.MaxRuntimeS, c.want)
		}
	}
}
