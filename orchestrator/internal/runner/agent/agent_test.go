// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// The test binary is also the supervisor (as the controller's own subcommand is) and the body:
// TestMain dispatches on its first argument.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case SupervisorCommand:
			os.Exit(Supervise(os.Args[2:]))
		case "agent-body":
			os.Exit(fakeBody(os.Args[2:]))
		}
	}
	os.Exit(m.Run())
}

// fakeBody is a minimal runner body: it reads its inputs as the contract says and does what its
// mode asks.
func fakeBody(args []string) int {
	out := os.Getenv("HNX_RUN_DIR")
	creds := os.Getenv("CREDENTIALS_DIRECTORY")
	stream := func(lines ...string) {
		f, _ := os.OpenFile(filepath.Join(out, "usage.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		for _, l := range lines {
			fmt.Fprintln(f, l)
		}
		f.Close()
	}
	call := `{"type":"call","role":"main-reasoner","sized":true,"input_tokens":10,"output_tokens":3,"span_id":"00f067aa0ba902b7"}`
	answer := func(s string) { _ = os.WriteFile(filepath.Join(out, "answer"), []byte(s), 0o600) }
	switch args[0] {
	case "answer":
		stream(call, `{"type":"end","session_id":"s-1","turns":1}`)
		answer("forty-two")
		return 0
	case "exit":
		n, _ := strconv.Atoi(args[1])
		return n
	case "no-end":
		answer("half")
		return 0
	case "explain":
		// a failed turn that says why in body.log, as the Hermes body does (with a control character
		// the run record must not carry)
		_ = os.WriteFile(filepath.Join(out, "body.log"), []byte("runtime stdout tail: 400 param reasoning_effort\x1b[31m\x00"), 0o660)
		stream(`{"type":"end","turns":1}`)
		return 1
	case "claim":
		stream(`{"type":"end","turns":1,"class":"` + args[1] + `"}`)
		return 1
	case "budget":
		stream(`{"type":"end","turns":1,"budget_exhausted":"tool_calls"}`)
		return 1
	case "invalid":
		stream(`{"type":"call","role":"main-reasoner","sized":true,"input_tokens":10,"output_tokens":3,"span_id":"00f067aa0ba902b7","prompt":"text"}`)
		answer("x")
		return 0
	case "oversize":
		f, _ := os.OpenFile(filepath.Join(out, "usage.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		_, _ = f.Write(make([]byte, 2<<20))
		f.Close()
		time.Sleep(30 * time.Second)
		return 0
	case "hang":
		time.Sleep(60 * time.Second)
		return 0
	case "detach":
		// hand the turn to a detached process of its own session that outlives the body, as a
		// runtime with a per-home gateway does (the shape of a lesson from the lab's first agent runtime), then answer
		cmd := exec.Command(os.Args[0], "agent-body", "hang")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			return 3
		}
		_ = os.WriteFile(args[1], []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o600)
		if len(args) > 2 && args[2] == "hang" {
			time.Sleep(60 * time.Second)
		}
		stream(call, `{"type":"end","turns":1}`)
		answer("done")
		return 0
	case "kill-self":
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		return 0
	case "dump":
		entries, _ := os.ReadDir(creds)
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		spec, _ := os.ReadFile(filepath.Join(creds, "spec"))
		doc, _ := json.Marshal(map[string]any{"env": os.Environ(), "argv": os.Args, "inputs": names, "spec": string(spec)})
		stream(`{"type":"end","turns":0}`)
		answer(string(doc))
		return 0
	}
	return 99
}

const runID = "0123456789abcdef0123456789abcdef"

// testGatewayURL is the pinned gateway of the tests' configurations: a loopback discard port the
// fake bodies never dial.
const testGatewayURL = "http://127.0.0.1:9"

func newRunner(t *testing.T, mut func(*Config)) *Runner {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "gateway.key")
	if err := os.WriteFile(key, []byte("key-run-0001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runs := filepath.Join(dir, "runs")
	if err := os.Mkdir(runs, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Launcher: LauncherDevelopment, Unisolated: true,
		Body:        []string{os.Args[0], "agent-body"},
		ExitClasses: map[int]runner.Class{69: runner.BackendFault, 75: runner.ConcurrencyLimited, 1: runner.TurnFailed},
		GatewayURL:  "http://127.0.0.1:9", GatewayKeyFile: key, RunDirBase: runs,
		Supervisor: []string{os.Args[0], SupervisorCommand}, GatewayWait: 100 * time.Millisecond,
	}
	if mut != nil {
		mut(&cfg)
	}
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func session(mode ...string) runner.Session {
	return runner.Session{
		RunID: runID, AgentKey: "triage", Lane: runner.LaneReal, Prompt: "Answer the question.",
		Toolsets: []string{"notes"}, Target: runner.Target{Backend: "engine-a", Home: "main-reasoner"},
		Limits: runner.Limits{Timeout: 30 * time.Second}, GatewayTag: "hnx/" + runID,
	}
}

func withBody(r *Runner, args ...string) *Runner {
	c := r.cfg
	c.Body = append([]string{os.Args[0], "agent-body"}, args...)
	return &Runner{cfg: c}
}

func TestRun_ASessionAnswers(t *testing.T) {
	r := withBody(newRunner(t, nil), "answer")
	usage := filepath.Join(t.TempDir(), "u.json")
	s := session()
	s.UsagePath = usage
	res, err := r.Run(context.Background(), s)
	if err != nil || res.Response != "forty-two" || res.SessionID != "s-1" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if res.Usage["api_calls"] != 1.0 || res.Usage["input_tokens"] != 10.0 || res.Usage["model"] != "main-reasoner" {
		t.Fatalf("usage = %v", res.Usage)
	}
	if b, err := os.ReadFile(usage); err != nil || !strings.Contains(string(b), `"api_calls":1`) {
		t.Fatalf("usage file %q, %v", b, err)
	}
	if left, _ := os.ReadDir(r.cfg.RunDirBase); len(left) != 0 {
		t.Fatalf("the run's directory is left: %v", left)
	}
}

// ADR-0051 step 3's "an unmapped exit is Internal": whatever the status, a clean exit with no end
// record included, and Internal moves nothing.
func TestRun_AnUnmappedExitIsInternal(t *testing.T) {
	base := newRunner(t, nil)
	for name, args := range map[string][]string{
		"unmapped status":      {"exit", "42"},
		"clean, no end record": {"no-end"},
		"an invalid record":    {"invalid"},
	} {
		_, err := withBody(base, args...).Run(context.Background(), session())
		if err == nil || runner.ClassOf(err) != runner.Internal {
			t.Errorf("%s: err = %v (class %s), want Internal", name, err, runner.ClassOf(err))
		}
	}
	for code, want := range map[int]runner.Class{69: runner.BackendFault, 75: runner.ConcurrencyLimited, 1: runner.TurnFailed} {
		_, err := withBody(base, "exit", strconv.Itoa(code)).Run(context.Background(), session())
		if runner.ClassOf(err) != want {
			t.Errorf("exit %d: class %s, want %s", code, runner.ClassOf(err), want)
		}
	}
}

func TestRun_ClaimsNeedTheGateway(t *testing.T) {
	g := &fakeGateway{}
	r := newRunner(t, func(c *Config) { c.Gateway = g })
	for claim, want := range map[string]runner.Class{
		"ContextExceeded":    runner.Internal, // no 400 upstream_rejected recorded
		"TurnCap":            runner.TurnCap,
		"ToolCallParse":      runner.ToolCallParse,
		"ConcurrencyLimited": runner.ConcurrencyLimited, // never corroborated: still a wait
		"Stalled":            runner.Stalled,            // the runtime's own no-chunk timer: uncorroborated, a fault of the environment
	} {
		_, err := withBody(r, "claim", claim).Run(context.Background(), session())
		if got := runner.ClassOf(err); got != want {
			t.Errorf("%s: %s, want %s (%v)", claim, got, want, err)
		}
	}
	g.set([]GatewayRecord{{Status: 200}, {Status: 400, ErrorCode: "upstream_rejected"}})
	if _, err := withBody(r, "claim", "ContextExceeded").Run(context.Background(), session()); runner.ClassOf(err) != runner.ContextExceeded {
		t.Errorf("a corroborated claim: %v", err)
	}
	g.set([]GatewayRecord{{Status: 400, ErrorCode: "upstream_rejected"}, {Status: 200}})
	if _, err := withBody(r, "claim", "ContextExceeded").Run(context.Background(), session()); runner.ClassOf(err) != runner.Internal {
		t.Errorf("a refusal the runtime recovered from corroborated the claim: %v", err)
	}
	g.set([]GatewayRecord{{Status: 200}, {Status: 400, ErrorCode: "context_length_exceeded"}})
	if _, err := withBody(r, "claim", "ContextExceeded").Run(context.Background(), session()); runner.ClassOf(err) != runner.ContextExceeded {
		t.Errorf("a claim the gateway records as over the window: %v", err)
	}
	g.set([]GatewayRecord{{Status: 403, ErrorCode: "run_budget_exhausted"}})
	if _, err := withBody(r, "budget").Run(context.Background(), session()); runner.ClassOf(err) != runner.BudgetExhausted {
		t.Errorf("a refused budget: %v", err)
	}
	g.set([]GatewayRecord{{Status: 403, ErrorCode: "run_budget_exhausted", BudgetHeld: true}})
	if _, err := withBody(r, "budget").Run(context.Background(), session()); runner.ClassOf(err) != runner.TurnFailed {
		t.Errorf("a refusal of calls in flight is no spent budget: %v", err)
	}
	g.set([]GatewayRecord{{Status: 400, ErrorCode: "upstream_rejected"}})
	g.mu.Lock()
	g.dropped = 1 // dropped since the run started: the claim cannot be judged
	g.mu.Unlock()
	r2 := withBody(r, "claim", "ContextExceeded")
	g.mu.Lock()
	g.dropOnStart = true
	g.mu.Unlock()
	if _, err := r2.Run(context.Background(), session()); runner.ClassOf(err) != runner.Internal {
		t.Errorf("a claim judged while the gateway dropped records: %v", err)
	}
	if _, err := withBody(newRunner(t, nil), "budget").Run(context.Background(), session()); runner.ClassOf(err) != runner.TurnFailed {
		t.Errorf("a budget claim with no gateway view is the exit status's class: %v", err)
	}
}

// Cancel ends the whole session, a detached (setsid) descendant included: the shape of a runtime
// that hands its turn to a per-home gateway process outliving its caller (a lesson from the lab's first agent runtime;
// see the old lab's notes). The same body under a launcher that kills only the process group leaves it behind.
func TestRun_CancelEndsTheWholeSessionADetachedChildIncluded(t *testing.T) {
	for _, groupOnly := range []bool{false, true} {
		pidfile := filepath.Join(t.TempDir(), "daemon.pid")
		r := withBody(newRunner(t, func(c *Config) { c.groupOnly = groupOnly }), "detach", pidfile, "hang")
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		var err error
		wg.Add(1)
		go func() { defer wg.Done(); _, err = r.Run(ctx, session()) }()
		pid := waitPID(t, pidfile)
		cancel()
		wg.Wait()
		alive := waitGone(pid, 3*time.Second)
		if alive {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		switch {
		case !groupOnly && (alive || runner.ClassOf(err) != runner.KilledByController):
			t.Errorf("cancel: detached child alive %v, class %s (%v)", alive, runner.ClassOf(err), err)
		case groupOnly && !alive:
			t.Errorf("the group-only mutant ended the detached child: the check could not fail")
		}
	}
}

// A body that exits cleanly after detaching a process loses that process with the run: nothing of
// the run outlives Run.
func TestRun_ADetachedProcessEndsWithACleanRun(t *testing.T) {
	pidfile := filepath.Join(t.TempDir(), "daemon.pid")
	res, err := withBody(newRunner(t, nil), "detach", pidfile).Run(context.Background(), session())
	pid := waitPID(t, pidfile)
	if alive := waitGone(pid, 3*time.Second); alive {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("a detached process (pid %d) outlived the run", pid)
	}
	if err != nil || res.Response != "done" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

func TestRun_TheLaunchersOwnClasses(t *testing.T) {
	base := newRunner(t, nil)
	s := session()
	s.Limits.Timeout = 300 * time.Millisecond
	if _, err := withBody(base, "hang").Run(context.Background(), s); runner.ClassOf(err) != runner.TimeoutCeiling {
		t.Errorf("ceiling: %v", err)
	}
	if _, err := withBody(base, "oversize").Run(context.Background(), session()); runner.ClassOf(err) != runner.ResourceLimit {
		t.Errorf("the stream's bound: %v", err)
	}
	if _, err := withBody(base, "kill-self").Run(context.Background(), session()); runner.ClassOf(err) != runner.KilledExternally {
		t.Errorf("a signal the launcher did not send: %v", err)
	}
	s = session()
	s.Limits.StallTimeout, s.Limits.Liveness = 400*time.Millisecond, "cpu"
	if _, err := withBody(base, "hang").Run(context.Background(), s); runner.ClassOf(err) != runner.Stalled {
		t.Errorf("no CPU progress: %v", err)
	}
	s.Limits.Liveness = "progress"
	s.Limits.Timeout = 1500 * time.Millisecond
	if _, err := withBody(base, "hang").Run(context.Background(), s); runner.ClassOf(err) != runner.TimeoutCeiling {
		t.Errorf("progress liveness with no gateway view is frozen, never a stall: %v", err)
	}
	s.Limits.StallTimeout = 100 * time.Millisecond // under twice the gateway wait and a poll
	if _, err := withBody(base, "answer").Run(context.Background(), s); err == nil || runner.ClassOf(err) != runner.Internal || !errors.Is(err, errRefused) {
		t.Errorf("a stall timeout under the minimum ran: %v", err)
	}
}

// The body sees the run's inputs as credential files and nothing secret in its argv, environment
// or spec; the spec is the contract's, pinned to the configured gateway.
func TestRun_TheSpecAndEnvironmentCarryNoSecret(t *testing.T) {
	t.Setenv("HNX_TEST_SECRET", "s3cret-value")
	t.Setenv("HNX_ALLOWED", "yes")
	r := withBody(newRunner(t, func(c *Config) {
		c.EnvAllowlist = []string{"HNX_ALLOWED", "HNX_TEST_*"}
		c.DenyEnv = []string{"HNX_TEST_SECRET"}
	}), "dump")
	s := session()
	s.Servers = map[string]runner.Server{"notes": {Kind: "notes", Command: "/usr/bin/true"}}
	res, err := r.Run(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	var seen struct {
		Env    []string `json:"env"`
		Argv   []string `json:"argv"`
		Inputs []string `json:"inputs"`
		Spec   string   `json:"spec"`
	}
	if err := json.Unmarshal([]byte(res.Response), &seen); err != nil {
		t.Fatal(err)
	}
	text := strings.Join(seen.Env, "\n") + strings.Join(seen.Argv, " ") + seen.Spec
	for _, v := range []string{"key-run-0001", "s3cret-value", "Answer the question."} {
		if strings.Contains(text, v) {
			t.Errorf("the body sees %q outside its credentials", v)
		}
	}
	if !strings.Contains(text, "HNX_ALLOWED=yes") || !strings.Contains(text, "HNX_GATEWAY_URL=http://127.0.0.1:9") {
		t.Errorf("env = %v", seen.Env)
	}
	if strings.Join(seen.Inputs, ",") != "gateway-key,prompt,spec" {
		t.Errorf("inputs = %v", seen.Inputs)
	}
	var sp map[string]any
	if err := json.Unmarshal([]byte(seen.Spec), &sp); err != nil || sp["servers"].([]any)[0] != "notes" ||
		sp["target"].(map[string]any)["gateway_url"] != "http://127.0.0.1:9" {
		t.Fatalf("spec = %s (%v)", seen.Spec, err)
	}
}

func TestRun_RefusesBeforeStart(t *testing.T) {
	r := withBody(newRunner(t, nil), "answer")
	for name, mut := range map[string]func(*runner.Session){
		"run id not hex":        func(s *runner.Session) { s.RunID = "run-1" },
		"home is no model role": func(s *runner.Session) { s.Target.Home = "/etc/homes/a" },
		"unknown credential":    func(s *runner.Session) { s.Credentials = []string{"backend-key"} },
		"run token, no source":  func(s *runner.Session) { s.RunTokens = []string{runner.RunTokenGateway} },
		"unknown run token":     func(s *runner.Session) { s.RunTokens = []string{"run-token-other"} },
		"server command relative": func(s *runner.Session) {
			s.Servers = map[string]runner.Server{"notes": {Kind: "notes", Command: "notes-mcp"}}
		},
	} {
		s := session()
		mut(&s)
		if _, err := r.Run(context.Background(), s); err == nil || !errors.Is(err, errRefused) || runner.ClassOf(err) != runner.Internal {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestNew_Refusals(t *testing.T) {
	ok := Config{Launcher: LauncherDevelopment, Unisolated: true, Body: []string{"/bin/true"}, GatewayURL: "http://gw.example.internal:4000", GatewayKeyFile: "/k"}
	if _, err := New(ok); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Config){
		"undeclared unisolated": func(c *Config) { c.Unisolated = false },
		"unit launcher":         func(c *Config) { c.Launcher = "unit" },
		"relative body":         func(c *Config) { c.Body = []string{"agent"} },
		"engine path":           func(c *Config) { c.GatewayURL = "http://gw.example.internal:4000/v1" },
		"exit 0":                func(c *Config) { c.ExitClasses = map[int]runner.Class{0: runner.TurnFailed} },
		"exit as a stall":       func(c *Config) { c.ExitClasses = map[int]runner.Class{3: runner.Stalled} },
		"exit as context":       func(c *Config) { c.ExitClasses = map[int]runner.Class{3: runner.ContextExceeded} },
		"exit as a limit":       func(c *Config) { c.ExitClasses = map[int]runner.Class{3: runner.ResourceLimit} },
		"relative key":          func(c *Config) { c.GatewayKeyFile = "k" },
	} {
		c := ok
		mut(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseStream_Bounds(t *testing.T) {
	long := `{"type":"end","turns":1,"session_id":"` + strings.Repeat("a", MaxLineBytes) + `"}`
	deep := `{"type":"end","turns":1,"x":` + strings.Repeat(`{"a":`, 9) + `1` + strings.Repeat(`}`, 9) + `}`
	for name, raw := range map[string]string{"long": long, "deep": deep, "unknown type": `{"type":"note"}`, "zero span": `{"type":"call","role":"r","sized":false,"span_id":"0000000000000000"}`} {
		if _, why := parseStream([]byte(raw), DefaultMaxUsageBytes); why == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, why := parseStream([]byte(`{"type":"end","turns":1}`), 4); why == "" {
		t.Error("a stream over its bound was accepted")
	}
}

func waitPID(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(path); err == nil && strings.HasSuffix(string(b), "\n") {
			n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
			return n
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the body never wrote its detached child's pid")
	return 0
}

// waitGone reports whether pid is still running after up to d.
func waitGone(pid int, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if !running(pid) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
	return running(pid)
}

type fakeGateway struct {
	mu          sync.Mutex
	recs        []GatewayRecord
	dropped     uint64
	dropOnStart bool
	noWatermark bool // as a gateway without the field (this repository's, before it sent one)
	reads       int
}

func (g *fakeGateway) set(r []GatewayRecord) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.recs, g.dropped, g.dropOnStart, g.reads = r, 0, false, 0
}

func (g *fakeGateway) Records(context.Context, string, time.Time) ([]GatewayRecord, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]GatewayRecord(nil), g.recs...), nil
}

func (g *fakeGateway) Dropped(context.Context) (uint64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reads++
	if g.dropOnStart && g.reads > 1 {
		return g.dropped + 1, nil
	}
	return g.dropped, nil
}

func (g *fakeGateway) Watermark(context.Context) (time.Time, error) {
	if g.noWatermark {
		return time.Time{}, nil
	}
	return time.Now().Add(time.Second), nil
}

// The supervisor removes the run's inputs when the body ends, so a controller that crashes
// leaves no gateway key behind in its run directory.
func TestSupervise_RemovesTheInputsWhenTheBodyEnds(t *testing.T) {
	in := filepath.Join(t.TempDir(), "in")
	if err := os.Mkdir(in, 0o700); err != nil {
		t.Fatal(err)
	}
	writeKey := filepath.Join(in, "gateway-key")
	if err := os.WriteFile(writeKey, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	cmd := exec.Command(os.Args[0], SupervisorCommand, "3", "--", os.Args[0], "agent-body", "exit", "0")
	cmd.Env = append(os.Environ(), "CREDENTIALS_DIRECTORY="+in)
	cmd.ExtraFiles = []*os.File{wr}
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	wr.Close()
	if rec := readRecord(rd, nil); rec.Code == nil || *rec.Code != 0 {
		t.Fatalf("record = %+v", rec)
	}
	if _, err := os.Lstat(in); !os.IsNotExist(err) {
		t.Fatalf("the inputs are left: %v", err)
	}
}

// Against a gateway that reports no watermark (an older one of this repository), the record that
// names the window is the only corroboration there is.
func TestRun_ContextClaimWithAGatewayThatReportsNoWatermark(t *testing.T) {
	g := &fakeGateway{noWatermark: true}
	r := newRunner(t, func(c *Config) { c.Gateway = g })
	class := func() runner.Class {
		_, err := withBody(r, "claim", "ContextExceeded").Run(context.Background(), session())
		return runner.ClassOf(err)
	}
	for name, c := range map[string]struct {
		recs []GatewayRecord
		want runner.Class
	}{
		"the window's record": {[]GatewayRecord{{Status: 200}, {Status: 400, ErrorCode: "context_length_exceeded"}}, runner.ContextExceeded},
		"any other refusal":   {[]GatewayRecord{{Status: 400, ErrorCode: "upstream_rejected"}}, runner.Internal},
		"recovered from":      {[]GatewayRecord{{Status: 400, ErrorCode: "context_length_exceeded"}, {Status: 200}}, runner.Internal},
		"no record":           {nil, runner.Internal},
	} {
		g.set(c.recs)
		if got := class(); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	g.set([]GatewayRecord{{Status: 400, ErrorCode: "context_length_exceeded"}})
	g.mu.Lock()
	g.dropOnStart = true
	g.mu.Unlock()
	if got := class(); got != runner.Internal {
		t.Errorf("a claim judged while the gateway dropped records: %s", got)
	}
}

// The report lists a run's tool calls by name and number, and at most runner.MaxToolEntries.
func TestSummaryListsAndBoundsToolCalls(t *testing.T) {
	var b strings.Builder
	for i := range 10000 {
		fmt.Fprintf(&b, `{"type":"tool_call","server":"notes","tool":"notes_query","start":"2026-12-01T10:00:00Z","duration_ms":1,"outcome":"ok","span_id":"%016x"}`+"\n", i+1)
	}
	recs, why := parseStream([]byte(b.String()), 4<<20)
	if why != "" {
		t.Fatal(why)
	}
	u := summary(recs, "main-reasoner")
	list, _ := u[runner.UsageToolEntries].([]any)
	if u["tool_calls"] != 10000.0 || len(list) != runner.MaxToolEntries || u[runner.UsageToolEntriesLeftOut] != 10000.0-runner.MaxToolEntries {
		t.Fatalf("%v calls, %d listed, %v left out", u["tool_calls"], len(list), u[runner.UsageToolEntriesLeftOut])
	}
	if first, _ := list[0].(map[string]any); len(first) != 6 || first["tool"] != "notes_query" || first["type"] != nil {
		t.Fatalf("entry %v", list[0])
	}
	if _, ok := summary(nil, "main-reasoner")[runner.UsageToolEntries]; ok {
		t.Fatal("a run with no tool call lists none")
	}
}

// The report sizes the run's calls: cached input is part of a prompt, and a size that a call without
// one could have beaten is left out, never told too small.
func TestSummarySizesTheLastAndTheLargestPrompt(t *testing.T) {
	const (
		big     = `{"type":"call","role":"r","sized":true,"input_tokens":1000,"output_tokens":5,"cache_read_tokens":60000,"span_id":"00000000000000a1"}`
		small   = `{"type":"call","role":"r","sized":true,"input_tokens":9000,"output_tokens":5,"span_id":"00000000000000a2"}`
		unsized = `{"type":"call","role":"r","sized":false,"span_id":"00000000000000a3"}`
	)
	for name, c := range map[string]struct {
		calls         []string
		last, largest any
	}{
		"the largest is not the last": {[]string{small, big, small}, 9000.0, 61000.0},
		"one without a size":          {[]string{big, unsized, small}, 9000.0, nil},
		"the last without a size":     {[]string{big, unsized}, nil, nil},
		"no call":                     {nil, nil, nil},
	} {
		recs, why := parseStream([]byte(strings.Join(append(c.calls, ""), "\n")), 4<<20)
		if why != "" {
			t.Fatal(name, why)
		}
		u := summary(recs, "r")
		if u["last_prompt_tokens"] != c.last || u["max_prompt_tokens"] != c.largest {
			t.Errorf("%s: last %v, largest %v", name, u["last_prompt_tokens"], u["max_prompt_tokens"])
		}
	}
}
