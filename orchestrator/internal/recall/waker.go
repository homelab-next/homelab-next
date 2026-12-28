// SPDX-License-Identifier: Apache-2.0

// Package recall is the controller's part of an incident recall (ADR-0047 decision 12): it
// reads the active recalls from the broker, wakes every addressed profile with a run of its
// own, and tells the scheduler which runs are recall runs. It raises no budget and grants
// nothing.
package recall

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fleetstop"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// Submitter is the owner the store records for the controller's own recall runs.
const Submitter = "controller/recall"

// Gaps are the waits before each repeat of a waking that ended without an ack, from the end of
// the run before it: one waking and at most len(Gaps) repeats per recall and profile.
var Gaps = []time.Duration{5 * time.Minute, 15 * time.Minute, 45 * time.Minute}

// StaleAfter is how long an answer of the broker's is acted on without a newer one: longer than
// a slow start of the broker (it folds the records tree, up to about three minutes) and shorter
// than the fifteen minutes an agent has to ack. After it no run is replaced or woken.
const StaleAfter = 5 * time.Minute

// AckWindow is how long a queued recall run is held for calls that are not known before it is
// ended unused: the ack window of R-11 (ack_within_s).
const AckWindow = 15 * time.Minute

// The reasons a queued recall run is ended with, unused. One ended unheard is no waking.
const (
	UnheardReason = "recall: not dispatched: the active recalls were not known for longer than the ack window"
	EndedReason   = "recall: not dispatched: its recall is over"
)

// recentRuns is how many of a profile's newest jobs are asked whether one started since a recall.
const recentRuns = 100

// Store is what the waker needs of the job store.
type Store interface {
	GetJob(runID string) (*store.Job, error)
	FindByIdempotencyKey(submittedBy, key string) (*store.Job, error)
	ListJobs(f store.ListFilter) ([]*store.Job, error)
	CreateJob(j *store.Job) error
	SetRunRecall(runID, recall string) error
}

// Waker wakes the profiles an active recall addresses.
type Waker struct {
	Source Source
	Store  Store
	// Fleet is the fleet stop; nil = none. While stopped nothing is submitted.
	Fleet *fleetstop.Switch
	// Known reports whether an agent key has a profile.
	Known func(agentKey string) bool
	Now   func() time.Time
	Log   func(format string, args ...any)

	mu     sync.Mutex
	active []Record             // the last answer that could be read, oldest recall first
	heard  time.Time            // when it was read; zero = never
	began  time.Time            // the first time this waker was asked anything
	broken map[string]time.Time // recalls of the last answer that could not be read and have no earlier one
	said   map[string]bool
}

// Run ticks every interval until ctx ends.
func (w *Waker) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		w.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// For is the recall a run of agentKey dispatched now belongs to, and the profile's part: the
// oldest it has not acked, else the oldest active one.
func (w *Waker) For(agentKey string) (name, part string, drill, ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.fresh() {
		return "", "", false, false
	}
	for _, r := range w.active {
		for _, a := range r.Addressed {
			if a.Profile != "profile:"+agentKey {
				continue
			}
			if !a.Acked {
				return r.Recall, a.Part, r.Drill, true
			}
			if !ok {
				name, part, drill, ok = r.Recall, a.Part, r.Drill, true
			}
		}
	}
	return name, part, drill, ok
}

func (w *Waker) fresh() bool { return !w.heard.IsZero() && w.Now().Sub(w.heard) < StaleAfter }

// Due says what to do with a queued job before it is dispatched: a recall run of the waker's is
// held while its recall is not known to be on (the broker silent, stale or not yet asked, or the
// record unreadable), and ended, end being why, when the recall is over or the silence has lasted
// the ack window. Every other job is let be.
func (w *Waker) Due(job *store.Job) (hold bool, end string) {
	if job.SubmittedBy != Submitter {
		return false, ""
	}
	full, err := w.Store.GetJob(job.RunID) // the queue's row carries no recall
	if err != nil {
		w.report("due "+job.RunID, "recall: run=%s is held, it cannot be read: %v", job.RunID, err)
		return true, ""
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.start()
	unknownSince := func(since time.Time) (bool, string) {
		if now.Sub(since) > AckWindow {
			return false, UnheardReason
		}
		return true, ""
	}
	if !w.fresh() {
		if w.heard.IsZero() {
			return unknownSince(w.began)
		}
		return unknownSince(w.heard.Add(StaleAfter))
	}
	for _, r := range w.active {
		if full.Recall != "" && r.Recall != full.Recall {
			continue
		}
		for _, a := range r.Addressed {
			if a.Profile == "profile:"+job.AgentKey {
				return false, ""
			}
		}
	}
	for name, since := range w.broken {
		if full.Recall == "" || name == full.Recall {
			return unknownSince(since)
		}
	}
	return false, EndedReason
}

// start notes when the waker was first asked, and is now. Callers hold mu.
func (w *Waker) start() time.Time {
	now := w.Now()
	if w.began.IsZero() {
		w.began = now
	}
	return now
}

// Health is whether the recalls are known now, and when they were last read.
func (w *Waker) Health() (known bool, last time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.fresh(), w.heard
}

// Note records that runID was dispatched as a run of the recall name.
func (w *Waker) Note(runID, name string) {
	if err := w.Store.SetRunRecall(runID, name); err != nil {
		w.Log("recall: run=%s cannot be tagged %s: %v", runID, name, err)
	}
}

// Tick reads the recalls once and submits the runs that are due.
func (w *Waker) Tick(ctx context.Context) {
	w.mu.Lock()
	w.start()
	w.mu.Unlock()
	records, err := w.Source(ctx)
	if err != nil {
		// not known is not "none": the last answer stays for the runs, and nobody is woken
		w.report("source", "recall: the active recalls are not known, nobody is woken: %v", err)
		w.mu.Lock()
		stale := !w.heard.IsZero() && !w.fresh() // nothing to stop where nothing was ever read
		w.mu.Unlock()
		if stale {
			w.report("stale", "recall: no answer for %s: runs are no longer replaced", StaleAfter)
		}
		return
	}
	w.mu.Lock()
	if w.said["source"] {
		w.Log("recall: the broker answers again")
	}
	delete(w.said, "source")
	delete(w.said, "stale")
	w.heard = w.Now()
	before := make(map[string]Record, len(w.active))
	for _, r := range w.active {
		before[r.Recall] = r
	}
	active := make([]Record, 0, len(records))
	var readable []Record
	broken := map[string]time.Time{}
	for _, r := range records {
		switch {
		case r.Problem == "":
			active, readable = append(active, r), append(readable, r)
		case before[r.Recall].Recall != "":
			active = append(active, before[r.Recall])
		default:
			since, seen := w.broken[r.Recall]
			if !seen {
				since = w.heard
			}
			broken[r.Recall] = since
		}
	}
	w.active, w.broken = active, broken
	w.mu.Unlock()
	for _, r := range records {
		if r.Problem != "" {
			w.report("broken "+r.Recall, "recall: %s cannot be read, nobody is woken for it: %s", r.Recall, r.Problem)
		}
	}
	if w.Fleet != nil && w.Fleet.State().Stopped {
		return
	}
	for _, r := range readable {
		for _, a := range r.Addressed {
			if err := w.wake(r, a); err != nil {
				w.report("wake "+r.Recall+a.Profile, "recall: %s: %s cannot be woken: %v", r.Recall, a.Profile, err)
			}
		}
	}
}

// report logs what is wrong once, until it is forgotten.
func (w *Waker) report(key, format string, args ...any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.said[key] {
		return
	}
	if w.said == nil {
		w.said = map[string]bool{}
	}
	w.said[key] = true
	w.Log(format, args...)
}

// key is the idempotency key of the nth run of name for agentKey: the store never releases one,
// so a restarted controller knows what it submitted.
func key(name, agentKey string, n int) string {
	sum := sha256.Sum256([]byte(name))
	return fmt.Sprintf("recall/%s/%s/%d", hex.EncodeToString(sum[:8]), agentKey, n)
}

var unfinished = []store.State{store.StateQueued, store.StateAdmitted, store.StateRunning, store.StateAwaitingInference}

func (w *Waker) wake(r Record, a Addressed) error {
	agent, ok := strings.CutPrefix(a.Profile, "profile:")
	if !ok || !w.Known(agent) {
		return errors.New("no profile of the controller has that agent key")
	}
	for _, state := range unfinished {
		jobs, err := w.Store.ListJobs(store.ListFilter{AgentKey: agent, OwnRuns: true, State: state, Limit: 1})
		if err != nil || len(jobs) > 0 {
			return err // a run queued or running is let finish
		}
	}
	var last *store.Job // the newest run that was a waking
	n, spent := 0, 0    // keys taken, and wakings among them
	for ; ; n++ {
		j, err := w.Store.FindByIdempotencyKey(Submitter, key(r.Recall, agent, n))
		if errors.Is(err, store.ErrNotFound) {
			break
		}
		if err != nil {
			return err
		}
		if j.LocalFailedReason != UnheardReason {
			last, spent = j, spent+1
		}
	}
	switch {
	case last == nil:
		if a.Acked {
			ran, err := w.ranSince(agent, r.RecalledAt)
			if err != nil || ran {
				return err
			}
		}
	case a.Acked:
		return nil
	case spent > len(Gaps):
		w.report("gave up "+r.Recall+agent, "recall: %s: %s has not acked after %d runs; no more are submitted", r.Recall, a.Profile, spent)
		return nil
	case last.FinishedAt == nil || w.Now().Before(last.FinishedAt.Add(Gaps[spent-1])):
		return nil
	}
	return w.submit(r.Recall, agent, n, spent)
}

func (w *Waker) ranSince(agent, recalledAt string) (bool, error) {
	at, err := time.Parse(time.RFC3339, recalledAt)
	if err != nil {
		return false, fmt.Errorf("recalled_at %q is no time", recalledAt)
	}
	jobs, err := w.Store.ListJobs(store.ListFilter{AgentKey: agent, OwnRuns: true, Limit: recentRuns})
	if err != nil {
		return false, err
	}
	for _, j := range jobs {
		if j.StartedAt != nil && !j.StartedAt.Before(at) {
			return true, nil
		}
	}
	return false, nil
}

func (w *Waker) submit(name, agent string, n, spent int) error {
	id := make([]byte, 16)
	_, _ = rand.Read(id) // never fails
	j := &store.Job{
		RunID: hex.EncodeToString(id), AgentKey: agent, Priority: 50, State: store.StateQueued,
		IdempotencyKey: key(name, agent, n), SubmittedBy: Submitter, CreatedAt: w.Now().UTC(), Routine: true,
	}
	var err error
	create := func() {
		if err = w.Store.CreateJob(j); err == nil {
			err = w.Store.SetRunRecall(j.RunID, name)
		}
	}
	if w.Fleet == nil {
		create()
	} else if w.Fleet.Unless(create).Stopped {
		return nil // the next tick after the start submits it
	}
	if errors.Is(err, store.ErrDuplicateIdempotencyKey) {
		return nil
	}
	if err == nil {
		w.Log("recall: %s: run=%s wakes profile:%s (%d of at most %d)", name, j.RunID, agent, spent+1, len(Gaps)+1)
	}
	return err
}
