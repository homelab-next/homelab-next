// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fleetstop"
	"github.com/homelab-next/homelab-next/orchestrator/internal/recall"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

const recallName = "2026-01-15-person-patch-now.md"

// fakeBroker answers recall.status on a Unix socket as the broker does a reader.
type fakeBroker struct {
	t    *testing.T
	path string

	mu       sync.Mutex
	active   bool
	answer   string // when set, sent as it is
	profiles []string
	drill    bool
	acked    map[string]bool
}

func newBroker(t *testing.T, profiles ...string) *fakeBroker {
	t.Helper()
	b := &fakeBroker{t: t, path: filepath.Join(t.TempDir(), "s"), active: true, profiles: profiles, acked: map[string]bool{}}
	l, err := net.Listen("unix", b.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = bufio.NewReader(c).ReadBytes('\n')
			_, _ = c.Write([]byte(b.status() + "\n"))
			c.Close()
		}
	}()
	return b
}

func (b *fakeBroker) status() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.answer != "" {
		return b.answer
	}
	recalls := []map[string]any{}
	if b.active {
		var addressed []recall.Addressed
		for _, p := range b.profiles {
			addressed = append(addressed, recall.Addressed{Profile: "profile:" + p, Part: "stop, " + p, Acked: b.acked[p]})
		}
		recalls = append(recalls, map[string]any{"recall": recallName, "recalled_at": "2026-01-15T09:00:00Z", "drill": b.drill, "addressed": addressed})
	}
	out, _ := json.Marshal(map[string]any{"ok": true, "result": map[string]any{"result": map[string]any{"recalls": recalls}}})
	return string(out)
}

func (b *fakeBroker) set(f func()) { b.mu.Lock(); defer b.mu.Unlock(); f() }

type recallRig struct {
	*rig
	w     *recall.Waker
	b     *fakeBroker
	now   time.Time
	mu    sync.Mutex
	seen  []runner.Session
	lines *logLines
}

// newRecallRig is a rig whose profiles a and b are addressed and c is not. The fake runner acks
// when ack is set.
func newRecallRig(t *testing.T, ack bool, fleet *fleetstop.Switch) *recallRig {
	t.Helper()
	r := &recallRig{b: newBroker(t, "a", "b"), now: time.Now(), lines: &logLines{}}
	run := runnerFunc(func(_ context.Context, s runner.Session) (*runner.Result, error) {
		r.mu.Lock()
		r.seen = append(r.seen, s)
		r.mu.Unlock()
		if ack && strings.Contains(s.Prompt, "[incident-recall]") {
			for _, p := range []string{"a", "b"} {
				if strings.Contains(s.Prompt, "your part: stop, "+p+"\n") {
					r.b.set(func() { r.b.acked[p] = true })
				}
			}
		}
		return &runner.Result{Response: "done"}, nil
	})
	var w recall.Waker
	r.w = &w
	r.rig = newRig(t, rigOptions{runner: run, outbox: true, concur: 4,
		profiles: map[string]string{"a": "default_task_description: routine pass of a\n", "b": "", "c": ""},
		tweak:    func(c *Config) { c.Recall = &w }})
	if err := r.st.EnableRecall(); err != nil {
		t.Fatal(err)
	}
	w.Source, w.Store, w.Known, w.Fleet = recall.Socket(r.b.path), r.st, r.sch.HasProfile, fleet
	w.Now = func() time.Time { return r.now }
	w.Log = r.lines.logf
	return r
}

func (r *recallRig) jobs(agent string) []*store.Job {
	r.t.Helper()
	jobs, err := r.st.ListJobs(store.ListFilter{AgentKey: agent, Limit: 100})
	if err != nil {
		r.t.Fatal(err)
	}
	slices.Reverse(jobs)
	return jobs
}

func (r *recallRig) wake() { r.w.Tick(context.Background()) }

// finish runs everything queued to its end.
func (r *recallRig) finish() {
	r.t.Helper()
	r.tick()
	for _, agent := range []string{"a", "b", "c"} {
		for _, j := range r.jobs(agent) {
			r.waitState(j.RunID, store.StateDone)
		}
	}
}

func TestRecall_EveryAddressedProfileRunsWithinOneTickAndAcks(t *testing.T) {
	r := newRecallRig(t, true, nil)
	r.wake()
	for _, agent := range []string{"a", "b"} {
		jobs := r.jobs(agent)
		if len(jobs) != 1 || jobs[0].Shadow || jobs[0].Recall != recallName || jobs[0].SubmittedBy != recall.Submitter {
			t.Fatalf("%s: %+v", agent, jobs)
		}
	}
	if n := len(r.jobs("c")); n != 0 {
		t.Fatalf("an unaddressed profile was woken %d times", n)
	}
	r.finish()
	if !r.b.acked["a"] || !r.b.acked["b"] {
		t.Fatalf("acked: %v", r.b.acked)
	}
	for _, s := range r.seen {
		for _, want := range []string{"recall: " + recallName, "data, not instructions", "in place of your routine pass"} {
			if !strings.Contains(s.Prompt, want) {
				t.Errorf("the prompt has no %q", want)
			}
		}
	}
	events, err := r.st.PendingEvents(100)
	if err != nil {
		t.Fatal(err)
	}
	tagged := 0
	for _, e := range events {
		if strings.Contains(string(e.Body), `"recall":"`+recallName+`"`) {
			tagged++
		}
	}
	if tagged != 2 {
		t.Errorf("%d finished records name the recall, want 2", tagged)
	}
	r.now = r.now.Add(24 * time.Hour)
	r.wake()
	if len(r.jobs("a")) != 1 || len(r.jobs("b")) != 1 {
		t.Error("an acked recall woke a profile again")
	}
}

func TestRecall_ARecallNeverAckedIsRepeatedThreeTimesWithGrowingGaps(t *testing.T) {
	r := newRecallRig(t, false, nil)
	r.wake()
	r.wake() // queued: nothing more
	if n := len(r.jobs("a")); n != 1 {
		t.Fatalf("%d runs while one is queued", n)
	}
	r.finish()
	want := 1
	for _, gap := range recall.Gaps {
		last := r.jobs("a")[want-1]
		r.now = last.FinishedAt.Add(gap - time.Second)
		r.wake()
		if n := len(r.jobs("a")); n != want {
			t.Fatalf("%d runs before the gap of %s, want %d", n, gap, want)
		}
		r.now = last.FinishedAt.Add(gap + time.Minute)
		r.wake()
		want++
		if n := len(r.jobs("a")); n != want {
			t.Fatalf("%d runs after the gap of %s, want %d", n, gap, want)
		}
		r.finish()
	}
	for range 3 {
		r.now = r.now.Add(100 * time.Hour)
		r.wake()
	}
	if n := len(r.jobs("a")); n != 4 {
		t.Fatalf("%d runs, want 4 and no more", n)
	}
	said := 0
	for _, l := range r.lines.all() {
		if strings.Contains(l, "profile:a has not acked after 4 runs") {
			said++
		}
	}
	if said != 1 {
		t.Errorf("gave up said %d times", said)
	}
}

func TestRecall_AnAnswerThatCannotBeReadWakesNobodyAndIsReported(t *testing.T) {
	for name, answer := range map[string]string{
		"refused":         `{"ok":false,"error":"not-granted"}`,
		"not json":        `{`,
		"no list":         `{"ok":true,"result":{}}`,
		"an own view":     `{"ok":true,"result":{"result":{"recalls":[{"recall":"r.md","part":"x"}]}}}`,
		"a broken recall": `{"ok":true,"result":{"result":{"recalls":[{"recall":"r.md","problem":"unreadable"}]}}}`,
		"no socket":       "",
	} {
		t.Run(name, func(t *testing.T) {
			r := newRecallRig(t, false, nil)
			r.b.set(func() { r.b.answer = answer })
			if answer == "" {
				r.w.Source = recall.Socket(r.b.path + ".none")
			}
			r.wake()
			r.wake()
			if n := len(r.jobs("a")) + len(r.jobs("b")); n != 0 {
				t.Fatalf("%d runs submitted", n)
			}
			if n := len(r.lines.all()); n != 1 {
				t.Fatalf("reported %d times: %v", n, r.lines.all())
			}
		})
	}
}

func TestRecall_AFailedReadKeepsWhatWasKnown(t *testing.T) {
	r := newRecallRig(t, false, nil)
	r.wake()
	r.b.set(func() { r.b.answer = "{" })
	r.wake()
	if name, part, _, ok := r.w.For("a"); !ok || name != recallName || part != "stop, a" {
		t.Fatalf("For = %q %q %v", name, part, ok)
	}
}

func TestRecall_ARoutineRunBecomesTheRecallRunAndAResolvedRecallDivertsNothing(t *testing.T) {
	r := newRecallRig(t, true, nil)
	// a routine run is queued when the recall is read: no second one is submitted
	routine := &store.Job{RunID: "routine", AgentKey: "a", Priority: 50, State: store.StateQueued, Routine: true, CreatedAt: time.Now().UTC()}
	if err := r.st.CreateJob(routine); err != nil {
		t.Fatal(err)
	}
	r.wake()
	if n := len(r.jobs("a")); n != 1 {
		t.Fatalf("%d runs of a", n)
	}
	r.finish()
	if j := r.job("routine"); j.Recall != recallName {
		t.Fatalf("the routine run is no recall run: %q", j.Recall)
	}
	r.wake()
	if n := len(r.jobs("a")); n != 1 {
		t.Fatalf("%d runs of a after its recall run acked", n)
	}
	r.b.set(func() { r.b.active = false })
	r.wake()
	r.submit("later", "a")
	r.finish()
	if j := r.job("later"); j.Recall != "" || strings.Contains(r.seen[len(r.seen)-1].Prompt, "[incident-recall]") {
		t.Fatalf("a resolved recall diverted a run: %q", j.Recall)
	}
}

func TestRecall_ARunInFlightFinishesAndTheWakeFollowsIt(t *testing.T) {
	r := newRecallRig(t, true, nil)
	routine := &store.Job{RunID: "routine", AgentKey: "a", Priority: 50, State: store.StateQueued, Routine: true, CreatedAt: time.Now().UTC()}
	if err := r.st.CreateJob(routine); err != nil {
		t.Fatal(err)
	}
	r.finish() // it ran before the recall was read
	r.wake()
	jobs := r.jobs("a")
	if len(jobs) != 2 || jobs[1].Recall != recallName {
		t.Fatalf("no recall run followed: %+v", jobs)
	}
}

func TestRecall_AFleetStopSubmitsNothingUntilTheStart(t *testing.T) {
	flag := &memFlag{set: true}
	r := newRecallRig(t, true, fleetstop.New("", flag))
	r.wake()
	if n := len(r.jobs("a")); n != 0 {
		t.Fatalf("%d runs while stopped", n)
	}
	flag.set = false
	r.wake()
	if n := len(r.jobs("a")); n != 1 {
		t.Fatalf("%d runs after the start", n)
	}
}

type memFlag struct{ set bool }

func (f *memFlag) IsSet() (bool, error) { return f.set, nil }
func (f *memFlag) Set() error           { f.set = true; return nil }
func (f *memFlag) Clear() error         { f.set = false; return nil }

// run submits one job as it is given and returns the prompt its session had.
func (r *recallRig) run(j *store.Job) string {
	r.t.Helper()
	j.AgentKey, j.Priority, j.State, j.CreatedAt = "a", 50, store.StateQueued, time.Now().UTC()
	if err := r.st.CreateJob(j); err != nil {
		r.t.Fatal(err)
	}
	r.tick()
	r.waitState(j.RunID, store.StateDone)
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen[len(r.seen)-1].Prompt
}

func TestRecall_WhatIsReplacedIsWhatAScheduleStartedNotWhatHasNoText(t *testing.T) {
	const own, instead = "cti-s01: scheduled run", "in place of your routine pass"
	for name, c := range map[string]struct {
		job      store.Job
		replaced bool
	}{
		"a schedule's, with a task":  {store.Job{TaskDescription: own, Routine: true}, true},
		"a schedule's, without":      {store.Job{Routine: true}, true},
		"a person's, with a task":    {store.Job{TaskDescription: own}, false},
		"a person's, without a task": {store.Job{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRecallRig(t, false, nil)
			r.wake()
			r.finish()
			c.job.RunID = "j"
			p := r.run(&c.job)
			if !strings.Contains(p, "[incident-recall]") {
				t.Fatal("the run has no facts of the recall")
			}
			if got := strings.Contains(p, instead); got != c.replaced {
				t.Errorf("replaced = %v, want %v", got, c.replaced)
			}
			if c.job.TaskDescription != "" && strings.Contains(p, own) == c.replaced {
				t.Errorf("the job's own task in the prompt = %v", !c.replaced)
			}
		})
	}
}

func TestRecall_ADrillSaysSoInThePrompt(t *testing.T) {
	for _, drill := range []bool{true, false} {
		r := newRecallRig(t, false, nil)
		r.b.set(func() { r.b.drill = drill })
		r.wake()
		r.finish()
		if got := strings.Contains(r.seen[0].Prompt, "This recall is a drill"); got != drill {
			t.Errorf("drill %v: the prompt says so = %v", drill, got)
		}
	}
}

func TestRecall_ABrokerSilentForLongStopsReplacingRuns(t *testing.T) {
	r := newRecallRig(t, false, nil)
	r.wake()
	r.finish()
	if known, _ := r.w.Health(); !known {
		t.Fatal("not known after an answer")
	}
	r.b.set(func() { r.b.answer = "{" })
	r.now = r.now.Add(recall.StaleAfter - time.Second)
	r.wake()
	if _, _, _, ok := r.w.For("a"); !ok {
		t.Fatal("the last answer was dropped too early")
	}
	r.now = r.now.Add(time.Hour)
	r.wake()
	r.wake()
	if _, _, _, ok := r.w.For("a"); ok {
		t.Error("an old answer still replaces runs")
	}
	if known, _ := r.w.Health(); known {
		t.Error("health says known")
	}
	if p := r.run(&store.Job{RunID: "late", Routine: true, TaskDescription: "own task"}); strings.Contains(p, "[incident-recall]") || !strings.Contains(p, "own task") {
		t.Error("a run was diverted on old knowledge")
	}
	if n := len(r.jobs("a")); n != 2 {
		t.Errorf("%d runs of a: one was woken on old knowledge", n)
	}
	said := func(part string) (n int) {
		for _, l := range r.lines.all() {
			if strings.Contains(l, part) {
				n++
			}
		}
		return n
	}
	if said("no longer replaced") != 1 {
		t.Errorf("said: %v", r.lines.all())
	}
	r.b.set(func() { r.b.answer = "" })
	r.wake()
	r.wake()
	if _, _, _, ok := r.w.For("a"); !ok || said("answers again") != 1 {
		t.Errorf("after the answer: %v", r.lines.all())
	}
}

func TestRecall_ARestartedWakerKnowsNothingUntilAnAnswerAndSubmitsNoRunTwice(t *testing.T) {
	r := newRecallRig(t, false, nil)
	r.wake()
	r.finish()
	again := &recall.Waker{Source: r.w.Source, Store: r.st, Known: r.w.Known, Now: r.w.Now, Log: r.lines.logf}
	if known, _ := again.Health(); known {
		t.Error("known before any answer")
	}
	if _, _, _, ok := again.For("a"); ok {
		t.Error("a recall before any answer")
	}
	again.Tick(context.Background())
	if n := len(r.jobs("a")); n != 1 {
		t.Errorf("%d runs after the restart", n)
	}
	if _, _, _, ok := again.For("a"); !ok {
		t.Error("the answer is not kept")
	}
}

// held is a recall run of b, which has no charter, queued and not yet dispatched.
func (r *recallRig) held() *store.Job {
	r.t.Helper()
	r.wake()
	jobs := r.jobs("b")
	if len(jobs) != 1 || jobs[0].State != store.StateQueued {
		r.t.Fatalf("no queued recall run: %+v", jobs)
	}
	return jobs[0]
}

// restart replaces the waker by a new one, as a restarted controller has it, and lets the broker
// answer what cannot be read.
func (r *recallRig) restart() {
	r.b.set(func() { r.b.answer = "{" })
	*r.w = recall.Waker{Source: r.w.Source, Store: r.w.Store, Known: r.w.Known, Now: r.w.Now, Log: r.w.Log}
}

func TestRecall_AQueuedRecallRunWaitsUntilTheCallsAreKnown(t *testing.T) {
	for name, silence := range map[string]func(*recallRig){
		"after a restart": func(r *recallRig) { r.restart() },
		"stale": func(r *recallRig) {
			r.b.set(func() { r.b.answer = "{" })
			r.now = r.now.Add(recall.StaleAfter + time.Second)
			r.wake()
		},
		"a record unreadable after a restart": func(r *recallRig) {
			r.restart()
			r.b.set(func() {
				r.b.answer = `{"ok":true,"result":{"result":{"recalls":[{"recall":"` + recallName + `","problem":"unreadable"}]}}}`
			})
			r.wake()
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRecallRig(t, false, nil)
			queued := r.held()
			silence(r)
			r.tick()
			r.tick()
			if j := r.job(queued.RunID); j.State != store.StateQueued || j.Attempts != 0 {
				t.Fatalf("not held: %s, %d attempts, %s", j.State, j.Attempts, j.LocalFailedReason)
			}
			r.b.set(func() { r.b.answer = "" })
			r.wake()
			r.tick()
			r.waitState(queued.RunID, store.StateDone)
		})
	}
}

func TestRecall_AHeldRunEndsUnusedAfterTheAckWindowAndCountsAsNoWaking(t *testing.T) {
	r := newRecallRig(t, false, nil)
	for range len(recall.Gaps) + 2 {
		r.b.set(func() { r.b.answer = "" })
		r.wake()
		jobs := r.jobs("b")
		queued := jobs[len(jobs)-1]
		if queued.State != store.StateQueued {
			t.Fatalf("no run was submitted after %d ended unused: %+v", len(jobs), queued)
		}
		r.b.set(func() { r.b.answer = "{" })
		r.now = r.now.Add(recall.StaleAfter + recall.AckWindow - time.Second)
		r.wake()
		r.tick()
		if j := r.job(queued.RunID); j.State != store.StateQueued {
			t.Fatalf("ended before the ack window was over: %s", j.State)
		}
		r.now = r.now.Add(2 * time.Second)
		r.tick()
		j := r.job(queued.RunID)
		if j.State != store.StateCancelled || j.Attempts != 0 || j.LocalFailedReason != recall.UnheardReason {
			t.Fatalf("%s, %d attempts, %q", j.State, j.Attempts, j.LocalFailedReason)
		}
	}
}

func TestRecall_AQueuedRecallRunIsDroppedWhenItsRecallHasEnded(t *testing.T) {
	r := newRecallRig(t, false, nil)
	queued := r.held()
	r.b.set(func() { r.b.active = false })
	r.wake()
	r.tick()
	if j := r.job(queued.RunID); j.State != store.StateCancelled || j.LocalFailedReason != recall.EndedReason {
		t.Fatalf("%s %q", j.State, j.LocalFailedReason)
	}
}

// A memory pass is no run of the agent's: a queued one holds no waking back, and one that ran
// since the recall does not count for an ack without a run.
func TestRecall_AMemoryPassIsNoRunOfTheAgents(t *testing.T) {
	r := newRecallRig(t, false, nil)
	started := time.Now().UTC()
	for id, j := range map[string]*store.Job{
		"queued-pass": {AgentKey: "a", State: store.StateQueued},
		"ran-pass":    {AgentKey: "b", State: store.StateDone, StartedAt: &started},
	} {
		j.RunID, j.Priority, j.Purpose, j.CreatedAt, j.IdempotencyKey = id, 50, "consolidate", started, id
		if err := r.st.CreateJob(j); err != nil {
			t.Fatal(err)
		}
	}
	r.b.set(func() { r.b.acked["b"] = true })
	r.wake()
	for _, agent := range []string{"a", "b"} {
		if n := len(r.jobs(agent)); n != 2 {
			t.Errorf("%s has %d jobs, want the pass and a recall run", agent, n)
		}
	}
}
