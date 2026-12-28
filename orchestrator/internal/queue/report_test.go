// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner/runnertest"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runpack"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// call is what the report helper was given.
type call struct {
	req    runpack.ReportRequest
	answer string
	files  []string
}

// reportScript is the report helper in the test's own process.
type reportScript struct {
	records string
	// do decides what a call does; nil writes an applied outcome and exits 0.
	do func(ctx context.Context, runID string) (int, error)

	mu            sync.Mutex
	calls         []call
	running, most int
}

func (h *reportScript) write(runID string, o map[string]any) {
	raw, _ := json.Marshal(o)
	_ = os.WriteFile(filepath.Join(h.records, runID, "outcome.json"), raw, 0o640)
}

func (h *reportScript) applied(runID string) (int, error) {
	h.write(runID, map[string]any{"run_id": runID, "state": "applied"})
	return 0, nil
}

func (h *reportScript) launch(ctx context.Context, runID, dir string) (int, error) {
	var c call
	raw, err := os.ReadFile(filepath.Join(dir, "request"))
	if err == nil {
		err = json.Unmarshal(raw, &c.req)
	}
	if err != nil {
		return 0, err
	}
	answer, err := os.ReadFile(filepath.Join(dir, "answer"))
	if err != nil {
		return 0, err
	}
	c.answer = string(answer)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || info.Mode().Perm() != 0o600 {
			return 0, errors.New("a file that is not 0600")
		}
		c.files = append(c.files, e.Name())
	}
	h.mu.Lock()
	h.calls = append(h.calls, c)
	h.running++
	h.most = max(h.most, h.running)
	h.mu.Unlock()
	defer func() { h.mu.Lock(); h.running--; h.mu.Unlock() }()
	if h.do != nil {
		return h.do(ctx, runID)
	}
	return h.applied(runID)
}

func (h *reportScript) seen() []call {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.calls)
}

// reportRig is a rig with packs and reports, each through the real package runpack.
type reportRig struct {
	*rig
	pack     *scripted
	helper   *reportScript
	reporter *runpack.Reporter
	reports  *Reporting
}

func newReportRig(t *testing.T, extra string, tweak func(*Config)) *reportRig {
	t.Helper()
	p := &scripted{}
	b := builder(t, p, 2*time.Second)
	h := &reportScript{records: p.records}
	out := &reportRig{pack: p, helper: h, reporter: &runpack.Reporter{
		RecordsDir: p.records, Dir: filepath.Join(t.TempDir(), "report"), Limit: 5 * time.Second, Launch: h.launch,
	}}
	out.rig = goldenRig(t, extra, func(c *Config) {
		c.Packs = b
		out.reports = NewReporting(c.Store.(*store.Store), out.reporter, quiet)
		c.Reports = out.reports
		if tweak != nil {
			tweak(c)
		}
	})
	t.Cleanup(out.reports.Stop)
	return out
}

// runOne runs one job to its end and waits for its report.
func (r *reportRig) runOne(id string) *store.Job {
	r.t.Helper()
	r.submit(id, defaultProfile)
	r.tick()
	r.reports.Wait()
	return r.job(id)
}

// atHandOver runs check at the first read of the job store: Finished's.
type atHandOver struct {
	ReportStore
	once  sync.Once
	check func(runID string)
}

func (s *atHandOver) GetJob(runID string) (*store.Job, error) {
	s.once.Do(func() { s.check(runID) })
	return s.ReportStore.GetJob(runID)
}

const (
	idA = "0000000000000000000000000000000a"
	idB = "0000000000000000000000000000000b"
)

// The run is finished, its capacity released and its event out before the helper starts, and a
// helper that hangs holds neither the pass nor the job.
func TestRunReport_TheRunIsFinishedBeforeTheHelperStarts(t *testing.T) {
	r := newReportRig(t, packOn, nil)
	r.st.EnableOutbox(OutboxEventBuilder("svc:orchestrator", "hnx/"), 0, nil)
	started, release := make(chan struct{}), make(chan struct{})
	// the queue reads the job when it hands the run over, on the executor's own goroutine: what
	// is true then is true before any helper
	handed := &atHandOver{ReportStore: r.st}
	handed.check = func(runID string) {
		j, err := r.st.GetJob(runID)
		if err != nil {
			t.Error(err)
			return
		}
		if j.State != store.StateDone || j.FinishedAt == nil {
			t.Errorf("handed over while the run is %s", j.State)
		}
		if n := r.policy.InFlight("engine-a"); n != 0 {
			t.Errorf("handed over with %d claims held", n)
		}
		if events := outboxEvents(t, r.st, runID); events["homelabnext.agent.job.finished"] == nil {
			t.Errorf("handed over before the finished event: %v", slices.Collect(maps.Keys(events)))
		}
	}
	r.reports = NewReporting(handed, r.reporter, quiet)
	r.sch.cfg.Reports = r.reports
	t.Cleanup(r.reports.Stop)
	r.helper.do = func(_ context.Context, runID string) (int, error) {
		close(started)
		<-release // hangs
		return r.helper.applied(runID)
	}
	r.submit(idA, defaultProfile)
	waitClosed(t, r.tickAsync(context.Background()), "the pass, with the helper hanging")
	waitClosed(t, started, "the helper's start")
	if j := r.job(idA); j.State != store.StateDone || j.ReportState != "" {
		t.Errorf("job = %s %q", j.State, j.ReportState)
	}
	close(release)
	r.reports.Wait()
	if j := r.job(idA); j.State != store.StateDone || j.ReportState != "applied" || j.ReportClass != "" {
		t.Errorf("job = %s %q %q", j.State, j.ReportState, j.ReportClass)
	}
	c := r.helper.seen()[0]
	j := r.job(idA)
	if c.req.RunID != idA || c.req.State != "done" || c.req.PackID != j.PackID || c.req.PromptSHA256 != "sha256:"+j.PromptSHA256 ||
		c.req.FinishedAt != j.FinishedAt.UTC().Format(time.RFC3339Nano) || c.answer != j.ResponseBody {
		t.Errorf("call = %+v\njob = %+v", c, j)
	}
	if !slices.Equal(c.files, []string{"answer", "request"}) {
		t.Errorf("files = %v", c.files)
	}
	if _, err := os.Stat(filepath.Join(r.reporter.Dir, idA)); !os.IsNotExist(err) {
		t.Errorf("the copies are still there: %v", err)
	}
	if n, ok := r.sch.ReportCounters(); !ok || n.Reports[ReportCount{defaultProfile, "applied", ""}] != 1 {
		t.Errorf("counters = %+v", n)
	}
}

// A helper that fails, times out or lies leaves report_state error and the job as it was.
func TestRunReport_AHelperThatFailsHangsOrLiesChangesNothingOfTheRun(t *testing.T) {
	for name, do := range map[string]func(r *reportRig) func(context.Context, string) (int, error){
		"exit 1": func(*reportRig) func(context.Context, string) (int, error) {
			return func(context.Context, string) (int, error) { return 1, nil }
		},
		"not started": func(*reportRig) func(context.Context, string) (int, error) {
			return func(context.Context, string) (int, error) { return 0, errors.New("no unit") }
		},
		"hangs": func(*reportRig) func(context.Context, string) (int, error) {
			return func(ctx context.Context, _ string) (int, error) { <-ctx.Done(); return 0, ctx.Err() }
		},
		"no outcome": func(*reportRig) func(context.Context, string) (int, error) {
			return func(context.Context, string) (int, error) { return 0, nil }
		},
		"another run's outcome": func(r *reportRig) func(context.Context, string) (int, error) {
			return func(_ context.Context, id string) (int, error) {
				r.helper.write(id, map[string]any{"run_id": idB, "state": "applied"})
				return 0, nil
			}
		},
		"an unknown state": func(r *reportRig) func(context.Context, string) (int, error) {
			return func(_ context.Context, id string) (int, error) {
				r.helper.write(id, map[string]any{"run_id": id, "state": "error"})
				return 0, nil
			}
		},
		"a class of another state": func(r *reportRig) func(context.Context, string) (int, error) {
			return func(_ context.Context, id string) (int, error) {
				r.helper.write(id, map[string]any{"run_id": id, "state": "applied", "class": "secret"})
				return 0, nil
			}
		},
		"an outcome that is a link": func(r *reportRig) func(context.Context, string) (int, error) {
			return func(_ context.Context, id string) (int, error) {
				other := filepath.Join(r.helper.records, "elsewhere")
				_ = os.WriteFile(other, []byte(`{"run_id":"`+id+`","state":"applied"}`), 0o640)
				_ = os.Symlink(other, filepath.Join(r.helper.records, id, "outcome.json"))
				return 0, nil
			}
		},
		"too large": func(r *reportRig) func(context.Context, string) (int, error) {
			return func(_ context.Context, id string) (int, error) {
				r.helper.write(id, map[string]any{"run_id": id, "state": "applied", "pad": strings.Repeat("x", 20<<10)})
				return 0, nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newReportRig(t, packOn, nil)
			r.reporter.Limit = 200 * time.Millisecond
			r.helper.do = do(r)
			j := r.runOne(idA)
			if j.State != store.StateDone || j.FailureClass != "" || j.ReportState != "error" || j.ReportClass != "" {
				t.Errorf("job = %s %q report %q %q", j.State, j.FailureClass, j.ReportState, j.ReportClass)
			}
		})
	}
}

// A failed or cancelled run's request says so, and the helper's not-applied is what the row gets.
func TestRunReport_AFailedRunsReportIsHandedInAsFailed(t *testing.T) {
	r := newReportRig(t, packOn, nil)
	r.helper.do = func(_ context.Context, id string) (int, error) {
		r.helper.write(id, map[string]any{"run_id": id, "state": "not-applied", "class": "run-state"})
		return 0, nil
	}
	r.run.(*runnertest.Runner).Script = []runnertest.Step{runnertest.Fail(runner.TurnFailed, "no")}
	j := r.runOne(idA)
	if j.State != store.StateFailed || j.ReportState != "not-applied" || j.ReportClass != "run-state" {
		t.Fatalf("job = %s report %q %q", j.State, j.ReportState, j.ReportClass)
	}
	if c := r.helper.seen(); len(c) != 1 || c[0].req.State != "failed" || c[0].answer != "" {
		t.Errorf("calls = %+v", c)
	}
}

// A run without a pack gets no helper: the row says no-pack only when the profile asked for one.
func TestRunReport_ARunWithoutAPackGetsNoHelper(t *testing.T) {
	asked := newReportRig(t, packOn, nil)
	failed(runpack.Profile)(asked.pack)
	if j := asked.runOne(idA); j.State != store.StateDone || j.ReportState != "not-applied" || j.ReportClass != "no-pack" {
		t.Errorf("asked: %s %q %q", j.State, j.ReportState, j.ReportClass)
	}
	off := newReportRig(t, "", nil)
	if j := off.runOne(idA); j.State != store.StateDone || j.ReportState != "" || j.ReportClass != "" {
		t.Errorf("not asked: %s %q %q", j.State, j.ReportState, j.ReportClass)
	}
	if n := len(asked.helper.seen()) + len(off.helper.seen()); n != 0 {
		t.Errorf("%d calls", n)
	}
}

// Two finished runs of one profile have their reports handled one after another, and the second
// run is not held up by the first's helper.
func TestRunReport_OneProfilesReportsRunOneAfterAnother(t *testing.T) {
	r := newReportRig(t, packOn, func(c *Config) { c.Concurrency = 1 })
	started, release := make(chan struct{}, 2), make(chan struct{})
	r.helper.do = func(_ context.Context, id string) (int, error) {
		started <- struct{}{}
		<-release
		return r.helper.applied(id)
	}
	r.submit(idA, defaultProfile)
	r.submit(idB, defaultProfile)
	for range 2 {
		waitClosed(t, r.tickAsync(context.Background()), "a pass")
	}
	for _, id := range []string{idA, idB} {
		if j := r.job(id); j.State != store.StateDone {
			t.Fatalf("run %s is %s while the first report is handled", id, j.State)
		}
	}
	<-started
	select {
	case <-started:
		t.Fatal("the second helper started beside the first")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	r.reports.Wait()
	if r.helper.most != 1 || r.job(idA).ReportState != "applied" || r.job(idB).ReportState != "applied" {
		t.Errorf("at once %d, %q, %q", r.helper.most, r.job(idA).ReportState, r.job(idB).ReportState)
	}
}

// A controller that stops in the middle records nothing; the next one catches up, and a second
// catching up takes nothing.
func TestRunReport_AStoppedControllerCatchesUpAtTheNextStart(t *testing.T) {
	r := newReportRig(t, packOn, nil)
	started := make(chan struct{})
	r.helper.do = func(ctx context.Context, _ string) (int, error) {
		close(started)
		<-ctx.Done()
		return 0, ctx.Err()
	}
	r.submit(idA, defaultProfile)
	r.tick()
	<-started
	stopped := make(chan struct{})
	go func() { r.reports.Stop(); close(stopped) }()
	waitClosed(t, stopped, "the stop, with a helper under way")
	if j := r.job(idA); j.State != store.StateDone || j.ReportState != "" {
		t.Fatalf("job = %s %q", j.State, j.ReportState)
	}
	r.helper.do = nil
	next := NewReporting(r.st, r.reporter, quiet)
	defer next.Stop()
	n, err := next.CatchUp()
	next.Wait()
	if err != nil || n != 1 || r.job(idA).ReportState != "applied" {
		t.Fatalf("caught up %d (%v): %q", n, err, r.job(idA).ReportState)
	}
	// the answer of a late start is the job row's
	if c := r.helper.seen(); c[len(c)-1].answer != r.job(idA).ResponseBody {
		t.Errorf("answer = %q", c[len(c)-1].answer)
	}
	if n, err := next.CatchUp(); err != nil || n != 0 {
		t.Errorf("a second catching up took %d (%v)", n, err)
	}
}

// Catching up takes a failed one again, records a stored outcome without a call, and marks a run
// whose folder is gone once, never to be tried again.
func TestRunReport_CatchingUpTriesAFailedOneAgainAndAGoneFolderOnce(t *testing.T) {
	r := newReportRig(t, packOn, nil)
	r.helper.do = func(context.Context, string) (int, error) { return 1, nil }
	r.runOne(idA)
	r.runOne(idB)
	catchUp := func() int {
		n, err := r.reports.CatchUp()
		if err != nil {
			t.Fatal(err)
		}
		r.reports.Wait()
		return n
	}
	calls := len(r.helper.seen())
	if n := catchUp(); n != 2 || len(r.helper.seen()) != calls+2 {
		t.Fatalf("took %d, %d calls", n, len(r.helper.seen())-calls)
	}
	// idA's helper had written its outcome before the controller saw it end
	r.helper.write(idA, map[string]any{"run_id": idA, "state": "none"})
	// idB's records are past their retention
	if err := os.RemoveAll(filepath.Join(r.helper.records, idB)); err != nil {
		t.Fatal(err)
	}
	calls = len(r.helper.seen())
	catchUp()
	if a, b := r.job(idA), r.job(idB); a.ReportState != "none" || b.ReportState != "error" || b.ReportClass != "no-record" {
		t.Fatalf("a %q, b %q %q", a.ReportState, b.ReportState, b.ReportClass)
	}
	if n := catchUp(); n != 0 || len(r.helper.seen()) != calls {
		t.Errorf("took %d again, %d calls", n, len(r.helper.seen())-calls)
	}
}

// A records directory that cannot be read proves nothing: the run is tried again.
func TestRunReport_AMissingRecordsDirectoryIsNotAGoneFolder(t *testing.T) {
	r := newReportRig(t, packOn, nil)
	r.helper.do = func(context.Context, string) (int, error) { return 1, nil }
	r.runOne(idA)
	r.reporter.RecordsDir = filepath.Join(t.TempDir(), "not-there")
	if _, err := r.reports.CatchUp(); err != nil {
		t.Fatal(err)
	}
	r.reports.Wait()
	if j := r.job(idA); j.ReportState != "error" || j.ReportClass != "" {
		t.Errorf("report = %q %q", j.ReportState, j.ReportClass)
	}
}

// A run that ended outside an executor never reached Finished: the serving controller's repeated
// catching up takes it, takes no failed one again, and leaves a run alone while its executor has
// not returned.
func TestRunReport_TheRepeatedCatchingUpTakesRunsThatNeverReachedFinished(t *testing.T) {
	r := newReportRig(t, packOn, nil)
	r.helper.do = func(context.Context, string) (int, error) { return 1, nil }
	r.runOne(idA) // its helper failed
	r.helper.do = nil
	r.sch.cfg.Reports = nil // the next run ends without reaching Finished
	r.submit(idB, defaultProfile)
	r.tick()
	r.sch.cfg.Reports = r.reports
	if j := r.job(idB); j.State != store.StateDone || j.PackID == "" || j.ReportState != "" {
		t.Fatalf("job = %s %q %q", j.State, j.PackID, j.ReportState)
	}
	// its executor has not returned
	r.sch.mu.Lock()
	r.sch.execs[idB] = &runExec{}
	r.sch.mu.Unlock()
	calls := len(r.helper.seen())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.reports.RunCatchUp(ctx, time.Millisecond); close(done) }()
	time.Sleep(50 * time.Millisecond)
	if n := len(r.helper.seen()) - calls; n != 0 {
		t.Errorf("%d calls for a run that is still executing", n)
	}
	r.sch.mu.Lock()
	delete(r.sch.execs, idB)
	r.sch.mu.Unlock()
	for end := time.Now().Add(5 * time.Second); r.job(idB).ReportState != "applied" && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	cancel()
	waitClosed(t, done, "the catching up's end")
	r.reports.Wait()
	if a, b := r.job(idA).ReportState, r.job(idB).ReportState; a != "error" || b != "applied" {
		t.Errorf("a %q, b %q", a, b)
	}
	if n := len(r.helper.seen()) - calls; n != 1 {
		t.Errorf("%d calls, want the one run's", n)
	}
}

// The retention command runs at once and then at every interval; a failure is counted.
func TestRunReport_TheRetentionRunsWithoutAnyRun(t *testing.T) {
	ran := make(chan struct{}, 8)
	rep := NewReporting(nil, &runpack.Reporter{Limit: time.Second, Retire: func(context.Context) (int, error) {
		select {
		case ran <- struct{}{}:
		default:
		}
		return 1, nil
	}}, quiet)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { rep.RunRetire(ctx, 5*time.Millisecond); close(done) }()
	for range 2 {
		waitClosed(t, ran, "a retention call")
	}
	cancel()
	waitClosed(t, done, "the retention's end")
	if n := rep.Counters().RetireFailed; n < 1 {
		t.Errorf("failed = %d", n)
	}
}
