// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"errors"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fleetstop"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// The fleet stop in the queue (ADR-0047 decision 11). While stopped nothing is admitted, the
// queued jobs stay queued, and every running run ends cancelled. A stop by route is enforced at
// once (Fleet.Stop); a stop file is seen by the next pass, at most a tick later.

// errFleetStopped is the cancel cause of a run the fleet stop ended.
var errFleetStopped = errors.New("queue: the fleet is stopped")

// Fleet is the scheduler's fleet stop: the switches, with a stop that also cancels what runs.
type Fleet struct{ sch *Scheduler }

// Fleet is the API's handle on the fleet stop; nil when none is configured.
func (sch *Scheduler) Fleet() *Fleet {
	if sch.cfg.Fleet == nil {
		return nil
	}
	return &Fleet{sch}
}

// State reads both switches.
func (f *Fleet) State() fleetstop.State { return f.sch.cfg.Fleet.State() }

// Unless runs admit unless stopped (fleetstop.Switch.Unless).
func (f *Fleet) Unless(admit func()) fleetstop.State { return f.sch.cfg.Fleet.Unless(admit) }

// Stop sets the flag and cancels every running run. An error means the flag was not stored; the
// runs are cancelled all the same.
func (f *Fleet) Stop() error {
	f.sch.stopMu.Lock()
	defer f.sch.stopMu.Unlock()
	err := f.sch.cfg.Fleet.Stop()
	f.sch.cancelRunning()
	return err
}

// Start clears the flag, once a stop's cancels under way are issued.
func (f *Fleet) Start() error {
	f.sch.stopMu.Lock()
	defer f.sch.stopMu.Unlock()
	return f.sch.cfg.Fleet.Start()
}

func (sch *Scheduler) stopped() bool {
	return sch.cfg.Fleet != nil && sch.cfg.Fleet.State().Stopped
}

// unlessStopped runs admit unless stopped, and reports whether it was.
func (sch *Scheduler) unlessStopped(admit func()) bool {
	if sch.cfg.Fleet == nil {
		admit()
		return false
	}
	return sch.cfg.Fleet.Unless(admit).Stopped
}

// enforceStop cancels what runs while stopped (every pass).
func (sch *Scheduler) enforceStop() {
	sch.stopMu.Lock()
	defer sch.stopMu.Unlock()
	if sch.stopped() {
		sch.cancelRunning()
	}
}

// cancelRunning cancels every admitted or running run: the rows', and the live executors' even
// when the rows cannot be listed.
func (sch *Scheduler) cancelRunning() {
	ids := map[string]bool{}
	for _, st := range []store.State{store.StateAdmitted, store.StateRunning} {
		jobs, err := sch.cfg.Store.ListByState(st)
		if err != nil {
			sch.logf("queue: fleet stop: cannot list the %s runs: %v", st, err)
			continue
		}
		for _, j := range jobs {
			ids[j.RunID] = true
		}
	}
	sch.mu.Lock()
	for id := range sch.execs {
		ids[id] = true
	}
	sch.mu.Unlock()
	for id := range ids {
		sch.cancelForStop(id)
	}
}

// cancelForStop moves one run off "running" and ends its session: the row first, so nothing the
// ended session reports is taken for a failure. A running run ends cancelled; one only admitted
// has not run and goes back to the queue.
func (sch *Scheduler) cancelForStop(runID string) {
	moved := false
	// The executor moves the row at most twice under a stop (admitted to running, and on).
	for range 4 {
		j, err := sch.cfg.Store.GetJob(runID)
		if err != nil {
			sch.logf("queue: fleet stop: run=%s cannot be read: %v", runID, err)
			break
		}
		to := store.StateCancelled
		if j.State == store.StateAdmitted {
			to = store.StateQueued
		} else if j.State != store.StateRunning {
			break
		}
		// marked before the row moves: the executor may count the outcome as soon as it has
		sch.mu.Lock()
		e := sch.execs[runID]
		sch.mu.Unlock()
		if e != nil && to == store.StateCancelled {
			e.byStop.Store(true)
		}
		err = sch.cfg.Store.UpdateState(runID, j.State, to)
		if err != nil && e != nil {
			e.byStop.Store(false)
		}
		if errors.Is(err, store.ErrStateConflict) {
			continue
		}
		if err != nil {
			sch.logf("queue: fleet stop: run=%s cannot be moved to %s: %v", runID, to, err)
			break
		}
		moved = to == store.StateCancelled
		sch.logf("queue: fleet stop: run=%s agent=%s %s", runID, j.AgentKey, to)
		break
	}
	sch.mu.Lock()
	e, live := sch.execs[runID]
	sch.mu.Unlock()
	switch {
	case live:
		e.cancel(errFleetStopped) // its executor emits the finished record
	case moved:
		sch.emitDeferredFinished(runID)
	}
}
