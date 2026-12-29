// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// fakeUnits is unitManager without systemd: Start runs the body as the template would (its
// inputs as credentials, the profile's key beside them, the run's directory), and the unit's end
// is the body's. CI's unit-launcher job runs the real one.
type fakeUnits struct {
	t       *testing.T
	r       func() *Runner
	key     []byte
	mu      sync.Mutex
	watches map[string]chan unitEnd
	procs   map[string]*exec.Cmd
	stopped []string
	started []string
	loaded  map[string]bool // Loaded's answer, for Sweep
	// startErr fails Start; end, when set, ends every unit so without running its body
	startErr error
	end      *unitEnd
}

func (f *fakeUnits) Watch(unit string) (<-chan unitEnd, func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ch := make(chan unitEnd, 1)
	f.watches[unit] = ch
	return ch, func() {}, nil
}

func (f *fakeUnits) Start(_ context.Context, unit string) error {
	f.mu.Lock()
	f.started = append(f.started, unit)
	ch := f.watches[unit]
	f.mu.Unlock()
	if f.startErr != nil {
		return f.startErr
	}
	if f.end != nil {
		ch <- *f.end
		return nil
	}
	slug, id, _ := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(unit, UnitPrefix), ".service"), "@")
	cfg := f.r().cfg
	creds := f.t.TempDir()
	for _, name := range InputNames {
		b, err := os.ReadFile(filepath.Join(cfg.Unit.InputRoot, id, "in", name))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(creds, name), b, 0o400); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(creds, runner.CredentialGatewayKey), f.key, 0o400); err != nil {
		return err
	}
	cmd := exec.Command(cfg.Body[0], cfg.Body[1:]...)
	cmd.Env = append(os.Environ(), "CREDENTIALS_DIRECTORY="+creds,
		"HNX_RUN_DIR="+filepath.Join(cfg.Unit.OutputRoot, slug, id))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	f.mu.Lock()
	f.procs[unit] = cmd
	f.mu.Unlock()
	go func() {
		err := cmd.Wait()
		ue := unitEnd{Result: "success", Code: cldExited}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			ws := ee.Sys().(syscall.WaitStatus)
			if ws.Signaled() {
				ue = unitEnd{Result: "signal", Code: cldKilled, Status: int32(ws.Signal())}
			} else {
				ue = unitEnd{Result: "exit-code", Code: cldExited, Status: int32(ws.ExitStatus())}
			}
		}
		ch <- ue
	}()
	return nil
}

func (f *fakeUnits) Stop(_ context.Context, unit string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = append(f.stopped, unit)
	if cmd := f.procs[unit]; cmd != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	}
	return nil
}

func (f *fakeUnits) CPU(context.Context, string) (uint64, error) { return 0, nil }

func (f *fakeUnits) Loaded(_ context.Context, unit string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loaded[unit], nil
}

// newUnitRunner is a unit launcher over fakeUnits, its roots in a temporary directory and the
// profile triage's output root made as the agent_users role makes it.
func newUnitRunner(t *testing.T, mut func(*Config), body ...string) (*Runner, *fakeUnits) {
	t.Helper()
	dir := t.TempDir()
	in, out, conf := filepath.Join(dir, "runs"), filepath.Join(dir, "out"), filepath.Join(dir, "etc")
	for _, d := range []string{in, filepath.Join(out, "triage"), filepath.Join(conf, "triage")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var r *Runner
	f := &fakeUnits{t: t, r: func() *Runner { return r }, key: []byte("key-run-0001\n"),
		watches: map[string]chan unitEnd{}, procs: map[string]*exec.Cmd{}, loaded: map[string]bool{}}
	cfg := Config{
		Launcher: LauncherUnit, Body: append([]string{os.Args[0], "agent-body"}, body...),
		ExitClasses: map[int]runner.Class{69: runner.BackendFault, 75: runner.ConcurrencyLimited, 1: runner.TurnFailed},
		GatewayURL:  testGatewayURL, GatewayWait: 100 * time.Millisecond,
		Unit:    UnitConfig{InputRoot: in, OutputRoot: out, ConfigRoot: conf},
		manager: f,
	}
	if mut != nil {
		mut(&cfg)
	}
	var err error
	if r, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	return r, f
}

func emptyDir(t *testing.T, dir string) {
	t.Helper()
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("%s is left with %v", dir, left)
	}
}

func TestUnit_ASessionAnswersAndLeavesNothing(t *testing.T) {
	r, f := newUnitRunner(t, nil, "answer")
	res, err := r.Run(context.Background(), session())
	if err != nil || res.Response != "forty-two" || res.SessionID != "s-1" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if want := "hnx-agent-triage@" + runID + ".service"; len(f.started) != 1 || f.started[0] != want {
		t.Fatalf("started %v, want %s", f.started, want)
	}
	emptyDir(t, r.cfg.Unit.InputRoot)
	emptyDir(t, filepath.Join(r.cfg.Unit.OutputRoot, "triage"))
}

// The inputs are the template's credentials: every name always written (a token not issued is
// empty), each 0600 in a 0700 directory, and the gateway key never among them.
func TestUnit_TheInputsAreTheTemplatesCredentials(t *testing.T) {
	r, _ := newUnitRunner(t, nil, "dump")
	res, err := r.Run(context.Background(), session())
	if err != nil {
		t.Fatal(err)
	}
	var seen struct {
		Inputs []string `json:"inputs"`
		Spec   string   `json:"spec"`
	}
	if err := json.Unmarshal([]byte(res.Response), &seen); err != nil {
		t.Fatal(err)
	}
	want := append(append([]string{}, InputNames...), runner.CredentialGatewayKey)
	if strings.Join(sorted(seen.Inputs), ",") != strings.Join(sorted(want), ",") {
		t.Fatalf("inputs %v, want %v", seen.Inputs, want)
	}
	if strings.Contains(seen.Spec, "key-run-0001") {
		t.Fatal("the spec carries the gateway key")
	}
}

func sorted(s []string) []string {
	c := append([]string{}, s...)
	for i := range c {
		for j := i + 1; j < len(c); j++ {
			if c[j] < c[i] {
				c[i], c[j] = c[j], c[i]
			}
		}
	}
	return c
}

func TestUnit_ExitsMapAsUnderTheDevelopmentLauncher(t *testing.T) {
	for args, want := range map[string]runner.Class{
		"exit 69": runner.BackendFault, "exit 75": runner.ConcurrencyLimited, "exit 1": runner.TurnFailed,
		"exit 42": runner.Internal, "no-end": runner.Internal, "kill-self": runner.KilledExternally,
	} {
		r, _ := newUnitRunner(t, nil, strings.Fields(args)...)
		_, err := r.Run(context.Background(), session())
		if runner.ClassOf(err) != want {
			t.Errorf("%s: class %s (%v), want %s", args, runner.ClassOf(err), err, want)
		}
	}
}

// The unit's own output goes to the journal, which the controller does not read: what a failed body
// wrote to body.log in its run directory is in the run's error, without its control characters.
func TestUnit_AFailedBodysBodyLogIsInTheRunsError(t *testing.T) {
	r, _ := newUnitRunner(t, nil, "explain")
	_, err := r.Run(context.Background(), session())
	if runner.ClassOf(err) != runner.TurnFailed {
		t.Fatalf("class %s (%v)", runner.ClassOf(err), err)
	}
	if want := "runtime stdout tail: 400 param reasoning_effort[31m"; !strings.Contains(err.Error(), want) {
		t.Fatalf("the error %q lacks %q", err, want)
	}
	if strings.ContainsAny(err.Error(), "\x1b\x00") {
		t.Fatalf("a control character reached the run's error: %q", err)
	}
}

// How the manager reports a unit's end maps to decision 10's classes.
func TestUnit_TheManagersEndsMap(t *testing.T) {
	for name, c := range map[string]struct {
		ue   unitEnd
		want runner.Class
	}{
		"oom":            {unitEnd{Result: "oom-kill", Code: cldKilled, Status: 9}, runner.ResourceLimit},
		"runtime max":    {unitEnd{Result: "timeout", Code: cldKilled, Status: 15}, runner.TimeoutCeiling},
		"never ran":      {unitEnd{Result: "resources"}, runner.Internal},
		"core dump":      {unitEnd{Result: "core-dump", Code: cldDumped, Status: 11}, runner.KilledExternally},
		"exit-code, 69 ": {unitEnd{Result: "exit-code", Code: cldExited, Status: 69}, runner.BackendFault},
	} {
		r, f := newUnitRunner(t, nil, "answer")
		f.end = &c.ue
		_, err := r.Run(context.Background(), session())
		if runner.ClassOf(err) != c.want {
			t.Errorf("%s: class %s (%v), want %s", name, runner.ClassOf(err), err, c.want)
		}
	}
}

func TestUnit_ACancelStopsTheUnit(t *testing.T) {
	r, f := newUnitRunner(t, nil, "hang")
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			f.mu.Lock()
			n := len(f.procs)
			f.mu.Unlock()
			if n > 0 {
				cancel()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	_, err := r.Run(ctx, session())
	f.mu.Lock()
	defer f.mu.Unlock()
	if runner.ClassOf(err) != runner.KilledByController || len(f.stopped) == 0 {
		t.Fatalf("class %s (%v), stopped %v", runner.ClassOf(err), err, f.stopped)
	}
	emptyDir(t, r.cfg.Unit.InputRoot)
}

func TestUnit_AStartTheManagerRefusesIsInternalAndLeavesNothing(t *testing.T) {
	r, f := newUnitRunner(t, nil, "answer")
	f.startErr = errors.New("Access denied")
	_, err := r.Run(context.Background(), session())
	if runner.ClassOf(err) != runner.Internal || !strings.Contains(err.Error(), "did not start") {
		t.Fatalf("err = %v", err)
	}
	emptyDir(t, r.cfg.Unit.InputRoot)
	emptyDir(t, filepath.Join(r.cfg.Unit.OutputRoot, "triage"))
}

// The keeps-inputs mutant is the one per-run-credential must fail: the check can fail.
func TestUnit_TheKeepsInputsMutantKeepsThem(t *testing.T) {
	r, _ := newUnitRunner(t, func(c *Config) { _ = SuiteMutant(c, "keeps-inputs") }, "answer")
	if _, err := r.Run(context.Background(), session()); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(r.cfg.Unit.InputRoot); len(left) != 1 {
		t.Fatalf("the mutant left %v", left)
	}
}

// A controller that crashed leaves run directories: Sweep stops a unit still loaded and removes
// both directories, and touches nothing that is not a run's.
func TestUnit_SweepClearsWhatACrashLeft(t *testing.T) {
	r, f := newUnitRunner(t, nil)
	other := "fedcba9876543210fedcba9876543210"
	for _, d := range []string{
		filepath.Join(r.cfg.Unit.InputRoot, runID, "in"),
		filepath.Join(r.cfg.Unit.InputRoot, other),
		filepath.Join(r.cfg.Unit.OutputRoot, "triage", runID),
		filepath.Join(r.cfg.Unit.OutputRoot, "triage", other),
		filepath.Join(r.cfg.Unit.OutputRoot, "triage", "not-a-run"),
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.loaded[UnitName("triage", runID)] = true
	if errs := r.Sweep(context.Background()); len(errs) != 0 {
		t.Fatal(errs)
	}
	if len(f.stopped) != 1 || f.stopped[0] != UnitName("triage", runID) {
		t.Fatalf("stopped %v", f.stopped)
	}
	emptyDir(t, r.cfg.Unit.InputRoot)
	if left, _ := os.ReadDir(filepath.Join(r.cfg.Unit.OutputRoot, "triage")); len(left) != 1 || left[0].Name() != "not-a-run" {
		t.Fatalf("left %v", left)
	}
}

func TestUnit_NewRefusals(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"unisolated":       func(c *Config) { c.Unisolated = true },
		"a gateway key":    func(c *Config) { c.GatewayKeyFile = "/etc/key" },
		"relative root":    func(c *Config) { c.Unit.InputRoot = "runs" },
		"nested roots":     func(c *Config) { c.Unit.OutputRoot = c.Unit.InputRoot + "/out" },
		"no body":          func(c *Config) { c.Body = nil },
		"unknown launcher": func(c *Config) { c.Launcher = "chroot" },
	} {
		cfg := Config{
			Launcher: LauncherUnit, Body: []string{"/bin/true"}, GatewayURL: testGatewayURL,
			Unit: UnitConfig{InputRoot: "/var/lib/orchestrator/runs", OutputRoot: "/var/lib/hnx-agent", ConfigRoot: "/etc/hnx-agent"},
		}
		mut(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: New accepted it", name)
		}
	}
}

// RunPrepared is the suite's entry: a spec it decodes strictly and holds to the launcher's rules,
// and never a gateway key among the inputs.
func TestUnit_RunPreparedRefusals(t *testing.T) {
	r, _ := newUnitRunner(t, nil, "answer")
	sp, err := r.buildSpec(session(), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	good, _ := json.Marshal(sp)
	in := map[string][]byte{"prompt": []byte("p")}
	if o := r.RunPrepared(context.Background(), good, in, ""); o.Class != "" || o.Answer == nil || *o.Answer != "forty-two" {
		t.Fatalf("a good spec: %+v", o)
	}
	var doc map[string]any
	_ = json.Unmarshal(good, &doc)
	doc["command"] = "/bin/sh"
	unknown, _ := json.Marshal(doc)
	for name, c := range map[string]struct {
		spec []byte
		in   map[string][]byte
	}{
		"an unknown field": {unknown, in},
		"a gateway key":    {good, map[string][]byte{"prompt": []byte("p"), runner.CredentialGatewayKey: []byte("k")}},
		"not json":         {[]byte("{"), in},
	} {
		if o := r.RunPrepared(context.Background(), c.spec, c.in, ""); o.Class != runner.Internal.String() {
			t.Errorf("%s: %+v", name, o)
		}
	}
}

// A session marked as a memory pass that carries a toolset or a server, or leaves the runner its
// own server set, starts nothing.
func TestRun_APassWithAToolsetOrAServerIsRefused(t *testing.T) {
	pass := func(toolsets []string, servers map[string]runner.Server) runner.Session {
		s := session()
		s.Purpose, s.Toolsets, s.Servers = "consolidate", toolsets, servers
		return s
	}
	r := withBody(newRunner(t, nil), "answer")
	none := []string{runner.NoTools}
	for name, s := range map[string]runner.Session{
		"a toolset":            pass([]string{"notes"}, map[string]runner.Server{}),
		"no toolset named":     pass(nil, map[string]runner.Server{}),
		"a server":             pass(none, map[string]runner.Server{"notes": {Command: "/bin/true"}}),
		"the runner's servers": pass(none, nil),
	} {
		res, err := r.Run(context.Background(), s)
		if err == nil || runner.ClassOf(err) != runner.Internal || res.Response != "" {
			t.Errorf("%s: %v %q", name, err, res.Response)
		}
	}
	if res, err := r.Run(context.Background(), pass(none, map[string]runner.Server{})); err != nil || res.Response != "forty-two" {
		t.Errorf("a pass with nothing: %v", err)
	}
}
