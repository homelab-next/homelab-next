// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/backends"
	"github.com/homelab-next/homelab-next/orchestrator/internal/fleetstop"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner/runnertest"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// fleetRig is a rig with the fleet stop: its stop file is in a directory of its own, and its flag
// in the rig's store.
func fleetRig(t *testing.T, o rigOptions, wrap func(Store) Store) (*rig, string) {
	t.Helper()
	stop := filepath.Join(t.TempDir(), "stop")
	o.tweak = func(c *Config) {
		c.Fleet = fleetstop.New(stop, c.Store.(*store.Store).FleetFlag())
		if wrap != nil {
			c.Store = wrap(c.Store)
		}
	}
	return newRig(t, o), stop
}

// sessions is a runner whose sessions block until killed or released.
func sessions(release <-chan struct{}) *runnertest.Runner {
	return runnertest.New(runnertest.Block(release, "ok", nil))
}

func TestAStopCancelsWhatRunsKeepsTheQueueAndAStartResumes(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 4)
	run := runnertest.New(signalled(started, runnertest.Block(release, "ok", nil)))
	r, _ := fleetRig(t, rigOptions{runner: run, outbox: true}, nil)
	r.submit("running", defaultProfile)
	r.submit("waiting", defaultProfile)
	done := r.tickAsync(context.Background())
	<-started

	if err := errors.Join(r.sch.Fleet().Stop(), r.sch.Fleet().Stop()); err != nil {
		t.Fatal(err)
	}
	if got := r.job("running").State; got != store.StateCancelled {
		t.Fatalf("after Stop returned the run is %s", got)
	}
	waitClosed(t, done, "the cancelled session's end")
	r.pool.balanced(t)
	for range 3 {
		r.tick()
	}
	if got := r.job("waiting").State; got != store.StateQueued {
		t.Fatalf("the queued job is %s while stopped", got)
	}
	if n := len(run.Sessions()); n != 1 {
		t.Fatalf("%d sessions started", n)
	}
	if pending, err := r.st.DeferredFinishedPending(); err != nil || len(pending) != 0 {
		t.Fatalf("finished records still pending: %v, %v", pending, err)
	}
	close(release)
	if err := r.sch.Fleet().Start(); err != nil {
		t.Fatal(err)
	}
	r.tick()
	r.waitState("waiting", store.StateDone)
	if got := r.job("running").State; got != store.StateCancelled {
		t.Fatalf("a start revived the cancelled run: %s", got)
	}
}

func TestAStopFileIsSeenByTheNextPass(t *testing.T) {
	started := make(chan struct{}, 1)
	run := runnertest.New(signalled(started, runnertest.Block(make(chan struct{}), "ok", nil)))
	r, stop := fleetRig(t, rigOptions{runner: run}, nil)
	r.submit("running", defaultProfile)
	done := r.tickAsync(context.Background())
	<-started // the session is under way: only a pass can end it
	if err := os.WriteFile(stop, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r.tick()
	r.waitState("running", store.StateCancelled)
	waitClosed(t, done, "the cancelled session's end")
	r.pool.balanced(t)
	r.submit("later", defaultProfile)
	r.tick()
	// a start clears the flag only: the file holds
	if err := r.sch.Fleet().Start(); err != nil {
		t.Fatal(err)
	}
	r.tick()
	if got := r.job("later").State; got != store.StateQueued {
		t.Fatalf("with the stop file there the job is %s", got)
	}
}

// gatedStore holds one call, so a test can stop the fleet at that exact point.
type gatedStore struct {
	Store
	at      store.State
	reached chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *gatedStore) UpdateState(runID string, from, to store.State) error {
	if from == g.at && (to == store.StateRunning || to == store.StateAdmitted) {
		g.once.Do(func() { close(g.reached); <-g.release })
	}
	return g.Store.UpdateState(runID, from, to)
}

func TestAStopBetweenAdmissionAndRunningPutsTheJobBackAndStartsNoSession(t *testing.T) {
	g := &gatedStore{at: store.StateAdmitted, reached: make(chan struct{}), release: make(chan struct{})}
	run := sessions(nil)
	r, _ := fleetRig(t, rigOptions{runner: run}, func(s Store) Store { g.Store = s; return g })
	r.submit("starting", defaultProfile)
	done := r.tickAsync(context.Background())
	waitClosed(t, g.reached, "the admission")
	if err := r.sch.Fleet().Stop(); err != nil {
		t.Fatal(err)
	}
	close(g.release)
	waitClosed(t, done, "the executor's end")
	if got := r.job("starting").State; got != store.StateQueued {
		t.Fatalf("the admitted job is %s, want queued", got)
	}
	if n := len(run.Sessions()); n != 0 {
		t.Fatalf("%d sessions started", n)
	}
	r.pool.balanced(t)
}

// stopFileAtRunning drops the stop file as a job becomes running: no pass sees it before the
// executor would start the session.
type stopFileAtRunning struct {
	Store
	drop func()
}

func (s *stopFileAtRunning) UpdateState(runID string, from, to store.State) error {
	err := s.Store.UpdateState(runID, from, to)
	if to == store.StateRunning {
		s.drop()
	}
	return err
}

func TestAStopFileSetWhileAJobStartsStartsNoSession(t *testing.T) {
	w := &stopFileAtRunning{}
	run := sessions(nil)
	r, stop := fleetRig(t, rigOptions{runner: run}, func(s Store) Store { w.Store = s; return w })
	w.drop = func() {
		if err := os.WriteFile(stop, nil, 0o600); err != nil {
			t.Error(err)
		}
	}
	r.submit("starting", defaultProfile)
	waitClosed(t, r.tickAsync(context.Background()), "the executor's end")
	if got := r.job("starting").State; got != store.StateCancelled {
		t.Fatalf("the run is %s", got)
	}
	if n := len(run.Sessions()); n != 0 {
		t.Fatalf("%d sessions started", n)
	}
	r.pool.balanced(t)
}

func TestAStopWaitsForTheAdmissionUnderWayAndCancelsIt(t *testing.T) {
	g := &gatedStore{at: store.StateQueued, reached: make(chan struct{}), release: make(chan struct{})}
	run := sessions(nil)
	r, _ := fleetRig(t, rigOptions{runner: run}, func(s Store) Store { g.Store = s; return g })
	r.submit("admitting", defaultProfile)
	done := r.tickAsync(context.Background())
	waitClosed(t, g.reached, "the admission")
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		if err := r.sch.Fleet().Stop(); err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-stopped:
		t.Fatal("Stop returned while an admission was under way")
	case <-time.After(50 * time.Millisecond):
	}
	close(g.release)
	waitClosed(t, stopped, "the stop")
	waitClosed(t, done, "the executor's end")
	if got := r.job("admitting").State; got != store.StateQueued && got != store.StateCancelled {
		t.Fatalf("the run is %s after the stop", got)
	}
	r.pool.balanced(t)
}

func TestAStopFileBetweenAttemptsStartsNoFurtherSession(t *testing.T) {
	var stop string
	run := runnertest.New(func(context.Context, runner.Session) (*runner.Result, error) {
		if err := os.WriteFile(stop, nil, 0o600); err != nil {
			t.Error(err)
		}
		return runnertest.Fail(runner.TurnFailed, "x")(context.Background(), runner.Session{})
	}, runnertest.Answer("ok"))
	r, path := fleetRig(t, rigOptions{runner: run, profiles: map[string]string{defaultProfile: "max_attempts: 3\n"}}, nil)
	stop = path
	r.submit("retrying", defaultProfile)
	r.tick()
	if got := r.job("retrying").State; got != store.StateCancelled {
		t.Fatalf("the run is %s", got)
	}
	if n := len(run.Sessions()); n != 1 {
		t.Fatalf("%d sessions, want the first alone", n)
	}
	r.pool.balanced(t)
}

// Stops, starts and passes at once: every job ends somewhere a stop allows, and no claim is lost.
func TestStopAndStartRacingThePasses(t *testing.T) {
	release := make(chan struct{})
	close(release)
	r, _ := fleetRig(t, rigOptions{runner: sessions(release), concur: 3,
		backends: []backends.Backend{{Name: "engine-a", Home: "home-a"}}}, nil)
	for i := range 20 {
		r.submit("job-"+string(rune('a'+i)), defaultProfile)
	}
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 10 {
				if err := r.sch.Tick(context.Background()); err != nil {
					t.Error(err)
				}
			}
		}()
		go func() {
			defer wg.Done()
			for range 10 {
				if err := errors.Join(r.sch.Fleet().Stop(), r.sch.Fleet().Start()); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	for i := range 20 {
		switch got := r.job("job-" + string(rune('a'+i))).State; got {
		case store.StateQueued, store.StateDone, store.StateCancelled:
		default:
			t.Errorf("job %d is %s", i, got)
		}
	}
	r.pool.balanced(t)
}
