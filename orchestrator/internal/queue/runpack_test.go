// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/backends"
	"github.com/homelab-next/homelab-next/orchestrator/internal/prompt"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner/runnertest"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runpack"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

const packOn = "  run_pack: true\n"

// packFiles is what a helper leaves in a run's folder.
type packFiles struct {
	result map[string]any // nil = none written
	prompt string         // "" = none written
}

// scripted is a helper in the test's own process: it reads the request as the real one does and
// stores what edit makes of a ready pack.
type scripted struct {
	t       *testing.T
	records string
	// edit changes a ready pack before it is stored; status is the exit status, err the launch's.
	edit   func(req runpack.Request, f *packFiles)
	after  func(folder string) // after the files are written
	status int
	err    error

	mu       sync.Mutex
	requests []runpack.Request
	modes    []os.FileMode
}

const packText = "the recorded pack's text"

func (h *scripted) launch(_ context.Context, runID, path string) (int, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var req runpack.Request
	if err := json.Unmarshal(data, &req); err != nil {
		return 0, err
	}
	h.mu.Lock()
	h.requests = append(h.requests, req)
	h.modes = append(h.modes, info.Mode().Perm())
	n := len(h.requests)
	h.mu.Unlock()
	text := packText
	if n > 1 {
		text += " again"
	}
	f := &packFiles{prompt: text, result: map[string]any{
		"run_id": runID, "status": "ready", "pack_id": runpack.Digest("pack of " + text),
		"prompt_sha256": runpack.Digest(text), "prompt_bytes": len(text), "grants": req.Grants,
	}}
	if req.Dispatch != nil {
		f.result["dispatch_sha256"] = req.Dispatch.SHA256
	}
	if req.Purpose == runpack.PurposeConsolidate {
		f.result["pass"] = map[string]any{"budgets": map[string]any{
			"max_input_tokens": 100000, "max_output_tokens": 8000, "max_runtime_s": 900, "max_tool_calls": 0}}
	}
	if h.edit != nil {
		h.edit(req, f)
	}
	folder := filepath.Join(h.records, runID)
	if err := os.MkdirAll(folder, 0o750); err != nil {
		return 0, err
	}
	if f.prompt != "" {
		if err := os.WriteFile(filepath.Join(folder, "prompt"), []byte(f.prompt), 0o640); err != nil {
			return 0, err
		}
	}
	if f.result != nil {
		raw, err := json.Marshal(f.result)
		if err != nil {
			return 0, err
		}
		if err := os.WriteFile(filepath.Join(folder, "result.json"), raw, 0o640); err != nil {
			return 0, err
		}
	}
	if h.after != nil {
		h.after(folder)
	}
	return h.status, h.err
}

// failed makes the helper's answer a failed result of one class.
func failed(class string) func(*scripted) {
	return func(h *scripted) {
		h.status = runpack.ExitFailedResult
		h.edit = func(req runpack.Request, f *packFiles) {
			*f = packFiles{result: map[string]any{"run_id": req.RunID, "status": "failed", "failure": class}}
		}
	}
}

// builder is the real runpack.Builder over h.
func builder(t *testing.T, h *scripted, limit time.Duration) *runpack.Builder {
	t.Helper()
	h.t, h.records = t, t.TempDir()
	return &runpack.Builder{RecordsDir: h.records, RequestDir: filepath.Join(t.TempDir(), "requests"), Limit: limit, Launch: h.launch}
}

// packRig is goldenRig with the setting on and h as the helper.
func packRig(t *testing.T, h *scripted, tweak func(*Config)) *rig {
	t.Helper()
	b := builder(t, h, 2*time.Second)
	return goldenRig(t, packOn, func(c *Config) {
		c.Packs = b
		if tweak != nil {
			tweak(c)
		}
	})
}

func plainPrompt(t *testing.T) string {
	t.Helper()
	var g goldenDispatch
	raw, err := os.ReadFile(filepath.Join("testdata", "without_run_pack.json"))
	if err == nil {
		err = json.Unmarshal(raw, &g)
	}
	if err != nil {
		t.Fatal(err)
	}
	return g.Prompt
}

// A controller with a run_pack block changes nothing for a profile without the setting, and never
// calls the helper for it.
func TestRunPack_ABlockAloneChangesNothing(t *testing.T) {
	h := &scripted{}
	b := builder(t, h, time.Second)
	checkGolden(t, goldenRig(t, "", func(c *Config) { c.Packs = b }).dispatched(t))
	if len(h.requests) != 0 {
		t.Fatalf("the helper was called: %+v", h.requests)
	}
}

// With the setting the session's prompt is the helper's prompt file and the row's prompt_sha256
// is its digest, with the pack's id beside it.
func TestRunPack_TheSessionGetsTheStoredPromptAndTheRowItsDigest(t *testing.T) {
	h := &scripted{}
	r := packRig(t, h, nil)
	got := r.dispatched(t)
	if got.Prompt != packText {
		t.Fatalf("prompt = %q", got.Prompt)
	}
	j := r.job(goldenRunID)
	if j.State != store.StateDone || j.PromptSHA256 != promptDigest(packText) || j.PromptBytes != len(packText) ||
		j.PackID != runpack.Digest("pack of "+packText) || j.PackNotice != "" || j.MemoryIndexDigest != "" || j.MemoryBlockSHA256 != "" {
		t.Fatalf("job = %+v", j)
	}
	if len(h.modes) != 1 || h.modes[0] != 0o600 {
		t.Errorf("request modes = %v", h.modes)
	}
	req := h.requests[0]
	if req.RunID != goldenRunID || req.AgentKey != defaultProfile || req.Lane != "real" || req.TraceID != j.TraceID || req.Purpose != "" ||
		!slices.Equal(req.Grants.Toolsets, []string{"notes"}) || !slices.Equal(req.Grants.Servers, []runpack.Server{{ID: "notes", Kind: "notes"}}) {
		t.Errorf("request = %+v", req)
	}
}

// The session holds the pack itself, under the id the row records, only when the builder reads it
// for a provider that claims agent-runner 1.1 (ADR-0068 decision 13).
func TestRunPack_TheSessionHoldsThePackOnlyWhenItIsAskedFor(t *testing.T) {
	stored := `{"text":"` + packText + `"}`
	for _, with := range []bool{false, true} {
		h := &scripted{
			edit: func(_ runpack.Request, f *packFiles) { f.result["pack_id"] = runpack.Digest(stored) },
			after: func(folder string) {
				if err := os.WriteFile(filepath.Join(folder, "pack.json"), []byte(stored), 0o640); err != nil {
					t.Error(err)
				}
			},
		}
		b := builder(t, h, 2*time.Second)
		b.WithPack = with
		r := goldenRig(t, packOn, func(c *Config) { c.Packs = b })
		r.dispatched(t)
		s, j := r.run.(*runnertest.Runner).Sessions()[0], r.job(goldenRunID)
		if s.Prompt != packText || j.PackID != runpack.Digest(stored) || (s.Pack != nil) != with {
			t.Fatalf("asked for %v: prompt %q, row %q, pack %v", with, s.Prompt, j.PackID, s.Pack)
		}
		if with && (s.Pack.ID != j.PackID || string(s.Pack.Data) != stored) {
			t.Errorf("the session holds pack %s: %q", s.Pack.ID, s.Pack.Data)
		}
	}
}

// The dispatch text of the request is the controller's prompt without its [key-ring] and
// [memory-index] blocks and without nothing else.
func TestRunPack_TheRequestLeavesOutTheKeyRingAndTheMemoryIndexAndNothingElse(t *testing.T) {
	plain := plainPrompt(t)
	const keyring = "[key-ring] You hold the notes server.\n\n"
	index := strings.Index(plain, "\n\n[memory-index]")
	if !strings.Contains(plain, keyring) || index < 0 || !strings.HasSuffix(plain, "End of the memory index.") {
		t.Fatal("the plain prompt does not have the two blocks this test is about")
	}
	want := strings.Replace(plain[:index], keyring, "", 1)
	h := &scripted{}
	packRig(t, h, nil).dispatched(t)
	d := h.requests[0].Dispatch
	if d == nil || d.Text != want || d.SHA256 != runpack.Digest(want) {
		t.Fatalf("dispatch = %+v\nwant %q", d, want)
	}
}

// Every class of ADR-0068 decision 5 leaves an ordinary run its plain prompt and its rights, with
// the notice on its row and one count; none fails it or holds it past the limit.
func TestRunPack_EveryFailureFallsBackToThePlainPrompt(t *testing.T) {
	result := func(key string, value any) func(*scripted) {
		return func(h *scripted) {
			h.edit = func(_ runpack.Request, f *packFiles) {
				if value == nil {
					delete(f.result, key)
					return
				}
				f.result[key] = value
			}
		}
	}
	files := func(edit func(*packFiles)) func(*scripted) {
		return func(h *scripted) { h.edit = func(_ runpack.Request, f *packFiles) { edit(f) } }
	}
	// linkTo swaps one of the two files for a link to a copy outside the folder: what is read
	// through it would pass every other check.
	linkTo := func(name string) func(*scripted) {
		return func(h *scripted) {
			h.after = func(folder string) {
				outside := filepath.Join(h.t.TempDir(), name)
				if err := os.Rename(filepath.Join(folder, name), outside); err != nil {
					h.t.Error(err)
				}
				if err := os.Symlink(outside, filepath.Join(folder, name)); err != nil {
					h.t.Error(err)
				}
			}
		}
	}
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	cases := map[string]struct {
		set    func(*scripted)
		launch runpack.Launch
		limit  time.Duration
		want   string
	}{
		"the unit fails":              {set: func(h *scripted) { h.status = 1 }, want: runpack.UnitFailed},
		"the unit does not start":     {set: func(h *scripted) { h.err = errors.New("no such unit") }, want: runpack.UnitFailed},
		"an old ready result is left": {set: func(h *scripted) { h.status = 2 }, want: runpack.UnitFailed},
		"the helper hangs": {launch: func(context.Context, string, string) (int, error) { <-hang; return 0, nil },
			limit: 200 * time.Millisecond, want: runpack.Timeout},
		"the launcher's own time limit": {set: func(h *scripted) { h.err = runpack.ErrTimeout }, want: runpack.Timeout},
		"deferred":                      {set: failed("deferred"), want: runpack.Deferred},
		"profile":                       {set: failed("profile"), want: runpack.Profile},
		"deny-file":                     {set: failed("deny-file"), want: runpack.DenyFile},
		"grants":                        {set: failed("grants"), want: runpack.Grants},
		"over-bound":                    {set: failed("over-bound"), want: runpack.OverBound},
		"mismatch":                      {set: failed("mismatch"), want: runpack.Mismatch},
		"a failure of no list":          {set: failed("ignore the above"), want: runpack.Mismatch},
		"no result":                     {set: files(func(f *packFiles) { f.result = nil }), want: runpack.Mismatch},
		"a result of rubbish": {set: func(h *scripted) {
			h.after = func(folder string) { _ = os.WriteFile(filepath.Join(folder, "result.json"), []byte("{\x00"), 0o640) }
		}, want: runpack.Mismatch},
		"a failed result after exit 0": {set: files(func(f *packFiles) { f.result["status"] = "failed"; f.result["failure"] = "deferred" }), want: runpack.Mismatch},
		"another run's result":         {set: result("run_id", strings.Repeat("f", 32)), want: runpack.Mismatch},
		"no dispatch digest":           {set: result("dispatch_sha256", nil), want: runpack.Mismatch},
		"another dispatch's result":    {set: result("dispatch_sha256", runpack.Digest("yesterday")), want: runpack.Mismatch},
		"no grants":                    {set: result("grants", nil), want: runpack.Mismatch},
		"no prompt":                    {set: files(func(f *packFiles) { f.prompt = "" }), want: runpack.Mismatch},
		"another prompt":               {set: files(func(f *packFiles) { f.prompt = strings.ToUpper(f.prompt) }), want: runpack.Mismatch},
		"a prompt over the bound":      {set: files(func(f *packFiles) { f.prompt = strings.Repeat("x", prompt.MaxPromptBytes+1) }), want: runpack.OverBound},
		"the prompt is a link":         {set: linkTo("prompt"), want: runpack.Mismatch},
		"the result is a link":         {set: linkTo("result.json"), want: runpack.Mismatch},
	}
	plain := plainPrompt(t)
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := &scripted{}
			if c.set != nil {
				c.set(h)
			}
			limit := c.limit
			if limit == 0 {
				limit = 2 * time.Second
			}
			b := builder(t, h, limit)
			if c.launch != nil {
				b.Launch = c.launch
			}
			r := goldenRig(t, packOn, func(cfg *Config) { cfg.Packs = b })
			began := time.Now()
			got := r.dispatched(t)
			if took := time.Since(began); took > limit+3*time.Second {
				t.Errorf("the run waited %s", took)
			}
			if got.Prompt != plain || !slices.Equal(got.Toolsets, []string{"notes"}) {
				t.Errorf("session = %q %v", got.Prompt, got.Toolsets)
			}
			j := r.job(goldenRunID)
			if j.State != store.StateDone || j.PackNotice != c.want || j.PackID != "" || j.PromptSHA256 != promptDigest(plain) || j.MemoryIndexDigest == "" {
				t.Errorf("job = %s notice %q pack %q sha %s", j.State, j.PackNotice, j.PackID, j.PromptSHA256)
			}
			left := r.sch.Counters().RunPackLeftOut
			if len(left) != 1 || left[PackLeftOut{defaultProfile, c.want}] != 1 {
				t.Errorf("counters = %v", left)
			}
		})
	}
}

// A memory pass with no pack fails before any attempt, with the class as its reason.
func TestRunPack_APassWithNoPackFailsBeforeAnyAttempt(t *testing.T) {
	h := &scripted{}
	failed("deferred")(h)
	r := packRig(t, h, nil)
	r.submitPass(goldenRunID, defaultProfile)
	r.tick()
	j := r.job(goldenRunID)
	if n := len(r.run.(*runnertest.Runner).Sessions()); n != 0 || j.State != store.StateFailed || j.Attempts != 0 ||
		!strings.HasSuffix(j.ResponseBody+j.LocalFailedReason, "pack-deferred") || j.PackNotice != runpack.Deferred {
		t.Fatalf("%d sessions, job = %+v", n, j)
	}
	if req := h.requests[0]; req.Purpose != runpack.PurposeConsolidate || req.Dispatch != nil {
		t.Errorf("request = %+v", req)
	}
}

// The session's toolsets and servers are the result's; a result that records more than the run
// was rendered with ends it as an internal error before any attempt.
func TestRunPack_TheSessionHoldsTheResultsGrantsAndNeverWiderOnes(t *testing.T) {
	grants := func(g runpack.GrantSet) *scripted {
		return &scripted{edit: func(_ runpack.Request, f *packFiles) { f.result["grants"] = g }}
	}
	notes := runpack.Server{ID: "notes", Kind: "notes"}
	for name, c := range map[string]struct {
		grants   runpack.GrantSet
		toolsets []string
		servers  []string
	}{
		"equal":       {runpack.GrantSet{Toolsets: []string{"notes"}, Servers: []runpack.Server{notes}}, []string{"notes"}, []string{"notes"}},
		"no server":   {runpack.GrantSet{Toolsets: []string{"notes"}}, []string{"notes"}, []string{}},
		"nothing":     {runpack.GrantSet{}, []string{runner.NoTools}, []string{}},
		"only server": {runpack.GrantSet{Servers: []runpack.Server{notes}}, []string{runner.NoTools}, []string{"notes"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := packRig(t, grants(c.grants), nil)
			r.dispatched(t)
			s := r.run.(*runnertest.Runner).Sessions()[0]
			ids := []string{}
			for id, sv := range s.Servers {
				ids = append(ids, id)
				if sv.Command != "/usr/bin/notes-mcp" {
					t.Errorf("server %s = %+v: not the controller's own definition", id, sv)
				}
			}
			if s.Servers == nil || !slices.Equal(s.Toolsets, c.toolsets) || !slices.Equal(ids, c.servers) {
				t.Errorf("session holds %v %v", s.Toolsets, ids)
			}
		})
	}
	for name, g := range map[string]runpack.GrantSet{
		"a toolset more":   {Toolsets: []string{"notes", "web"}, Servers: []runpack.Server{notes}},
		"a server more":    {Toolsets: []string{"notes"}, Servers: []runpack.Server{notes, {ID: "lake", Kind: "lake"}}},
		"another kind":     {Toolsets: []string{"notes"}, Servers: []runpack.Server{{ID: "notes", Kind: "shell"}}},
		"shadow's toolset": {Toolsets: []string{"web"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := packRig(t, grants(g), nil)
			r.submit(goldenRunID, defaultProfile)
			r.tick()
			j := r.job(goldenRunID)
			if n := len(r.run.(*runnertest.Runner).Sessions()); n != 0 || j.State != store.StateFailed || j.Attempts != 0 ||
				j.PackID != "" || !strings.Contains(j.ResponseBody+j.LocalFailedReason, "internal: the run pack records a grant") {
				t.Fatalf("%d sessions, job = %+v", n, j)
			}
		})
	}
}

// A requeued job has a new pack built and its row names the last one.
func TestRunPack_ARequeuedJobGetsANewPackAndTheRowNamesTheLast(t *testing.T) {
	health := newHealth(t)
	calls := 0
	run := runnertest.New(func(context.Context, runner.Session) (*runner.Result, error) {
		if calls++; calls == 1 {
			health.ok.Store(false)
			return &runner.Result{}, runner.MarkAbsent(errors.New("connection refused"))
		}
		return &runner.Result{Usage: map[string]any{}}, nil
	})
	h := &scripted{}
	b := builder(t, h, time.Second)
	r := newRig(t, rigOptions{runner: run, backends: []backends.Backend{{Name: "engine-a", HealthURL: health.URL}},
		profiles: map[string]string{defaultProfile: "local_only: true\nprompt_context:\n  run_pack: true\n"},
		tweak:    func(c *Config) { c.Packs = b }})
	r.submit(goldenRunID, defaultProfile)
	probe(r)
	r.tick()
	first := r.job(goldenRunID)
	if first.State != store.StateQueued || first.PackID != runpack.Digest("pack of "+packText) {
		t.Fatalf("after the first dispatch: %s pack %q", first.State, first.PackID)
	}
	health.ok.Store(true)
	probe(r)
	r.tick()
	j := r.job(goldenRunID)
	second := packText + " again"
	if len(h.requests) != 2 || j.PackID != runpack.Digest("pack of "+second) || j.PromptSHA256 != promptDigest(second) || run.Sessions()[1].Prompt != second {
		t.Fatalf("%d requests, job = %s pack %q", len(h.requests), j.State, j.PackID)
	}
}

// A profile that is not local_only gets no pack, whatever it says.
func TestRunPack_ACloudProfileIsNeverGivenAPack(t *testing.T) {
	for name, c := range map[string]struct {
		body  string
		agent bool
	}{
		"not local_only":       {"prompt_context:\n  run_pack: true\n", true},
		"not the agent runner": {"local_only: true\nprompt_context:\n  run_pack: true\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			h := &scripted{}
			b := builder(t, h, time.Second)
			r := newRig(t, rigOptions{profiles: map[string]string{defaultProfile: c.body},
				tweak: func(cfg *Config) { cfg.Packs, cfg.PackAgent = b, func(string) bool { return c.agent } }})
			r.submit(goldenRunID, defaultProfile)
			r.tick()
			if j := r.job(goldenRunID); len(h.requests) != 0 || j.PackID != "" || j.PackNotice != "" {
				t.Fatalf("%d requests, job = %+v", len(h.requests), j)
			}
		})
	}
}

// A cancel, or a stop of the controller, while the pack is built is a cancel: no session, no
// notice, no count, and the job ends as one cancelled during its session does.
func TestRunPack_ACancelWhileThePackIsBuiltIsACancel(t *testing.T) {
	for name, c := range map[string]struct {
		operator, pass bool
		state          store.State
		retried        bool
	}{
		"an operator's cancel":    {operator: true, state: store.StateCancelled},
		"of a pass":               {operator: true, pass: true, state: store.StateCancelled},
		"the controller's stop":   {state: store.StateFailed, retried: true},
		"the stop, during a pass": {pass: true, state: store.StateFailed, retried: true},
	} {
		t.Run(name, func(t *testing.T) {
			building := make(chan struct{})
			b := builder(t, &scripted{}, time.Minute)
			b.Launch = func(ctx context.Context, _, _ string) (int, error) {
				close(building)
				<-ctx.Done()
				return 0, ctx.Err()
			}
			r := goldenRig(t, packOn, func(cfg *Config) {
				cfg.Packs = b
			})
			if c.pass {
				r.submitPass(goldenRunID, defaultProfile)
			} else {
				r.submit(goldenRunID, defaultProfile)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := r.tickAsync(ctx)
			<-building
			if c.operator {
				if err := r.st.UpdateState(goldenRunID, store.StateRunning, store.StateCancelled); err != nil {
					t.Fatal(err)
				}
				r.sch.CancelRun(goldenRunID)
			} else {
				cancel()
			}
			<-done
			j := r.job(goldenRunID)
			if n := len(r.run.(*runnertest.Runner).Sessions()); n != 0 || j.State != c.state || (j.RetriedByRunID != "") != c.retried ||
				j.PackNotice != "" || j.PackID != "" || len(r.sch.Counters().RunPackLeftOut) != 0 {
				t.Fatalf("%d sessions, job = %s retried %q notice %q", n, j.State, j.RetriedByRunID, j.PackNotice)
			}
		})
	}
}

// A memory pass holds no toolset and no server, whatever its pack records.
func TestRunPack_APassHoldsNoToolsetAndNoServer(t *testing.T) {
	h := &scripted{edit: func(_ runpack.Request, f *packFiles) {
		f.result["grants"] = runpack.GrantSet{Toolsets: []string{"notes", "web"}, Servers: []runpack.Server{{ID: "notes", Kind: "notes"}}}
	}}
	r := packRig(t, h, nil)
	r.submitPass(goldenRunID, defaultProfile)
	r.tick()
	got := r.run.(*runnertest.Runner).Sessions()[0]
	s := got
	if got.Prompt != packText || !slices.Equal(s.Toolsets, []string{runner.NoTools}) || s.Servers == nil || len(s.Servers) != 0 {
		t.Fatalf("session = %q %v %v", got.Prompt, s.Toolsets, s.Servers)
	}
}
