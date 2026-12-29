// SPDX-License-Identifier: Apache-2.0

// Package agent is the controller's runner kind `agent` (ADR-0051): it runs each attempt as the
// agent-runner contract's process. It turns a runner.Session into the session spec, the run's
// inputs and the grants file, starts the provider's runner body through a launcher, and decides
// the attempt's class from how the body ended, its usage stream and the gateway's own records,
// never from text (decisions 6 and 10).
//
// The launcher here is the development launcher (decision 9): the body runs as the controller's
// own user, in a per-run supervisor (Supervise) that ends every descendant when the run stops. It
// isolates nothing, so it is barred from production in three places (controller check, serve,
// the overlay's validation); New refuses a configuration that has not declared it unisolated. The
// unit launcher (a systemd unit per run as the profile's user) is ADR-0051's step 4.
//
// A provider's body never assumes the launched process is the whole session: a runtime may hand
// its turn to a detached process of its own session. The supervisor's sweep (here) and the unit's
// cgroup (step 4) end it with the run, and a run that leaves one alive is Internal.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// Defaults of Config.
const (
	DefaultGatewayWait = 2 * time.Second
	DefaultCeiling     = 6 * time.Hour
	pollInterval       = 50 * time.Millisecond
	maxStderrBytes     = 64 << 10
	maxRecordBytes     = 4096
	maxKeyBytes        = 4096
	maxErrorExcerpt    = 2 << 10
)

// The launchers: the development launcher (ADR-0051 decision 9: the body as the controller's own
// user, for CI's namespace and the lab-in-a-box) and the unit launcher (decisions 7 and 8: each
// session in its own systemd unit, as its profile's user).
const (
	LauncherDevelopment = "development"
	LauncherUnit        = "unit"
)

// The contract's environment (ADR-0051 decision 8 and the protocol): the launcher sets these and
// nothing of the controller's may override them.
var ContractVariables = []string{"CREDENTIALS_DIRECTORY", "HNX_RUN_DIR", "HNX_GRANTS_FILE", "HNX_GRANTS_SHA256", "HNX_GATEWAY_URL"}

// TokenSource gives a run token's value to the launcher, which writes it as the run's credential
// file; the value never travels on the seam. ADR-0047's step 6 provides one; nil refuses a session
// that names a run token.
type TokenSource interface {
	RunToken(runID, name string) ([]byte, error)
}

// Config is the runner kind's configuration.
type Config struct {
	// Launcher is LauncherDevelopment; Unisolated must be true with it (ADR-0051 decision 9).
	Launcher   string
	Unisolated bool
	// Body is the provider's runner body: an absolute program and its arguments, no placeholders.
	Body []string
	// ContractVersion is the agent-runner contract version the provider's manifest claims: "1.1"
	// has a session's recorded pack handed to it in a spec 1.1; "" and "1.0" do not.
	ContractVersion string
	// ExitClasses maps the body's exit statuses to classes (the provider manifest's exit_classes);
	// an unmapped status is Internal, a clean exit included when it has no end record.
	ExitClasses map[int]runner.Class
	// GatewayURL is the gateway the deploy pins ($HNX_GATEWAY_URL): the spec names it and the body
	// sends the run's key, tokens and prompt nowhere else.
	GatewayURL string
	// GatewayKeyFile holds the gateway key the session presents (the development launcher's: the
	// unit launcher loads the profile's sealed key from its template).
	GatewayKeyFile string
	// Gateway reads the gateway's records; nil corroborates nothing (a claim needing the gateway
	// is Internal, and progress liveness never stalls a run).
	Gateway GatewayView
	// GatewayWait bounds the wait for the gateway's records to cover a run's end.
	GatewayWait time.Duration
	// MaxUsageBytes bounds the stream (past it while running is ResourceLimit), MaxResponseBytes
	// the answer.
	MaxUsageBytes    int64
	MaxResponseBytes int64
	// RunDirBase is where each run gets <run id>/{in,out}, removed when it ends.
	RunDirBase string
	// EnvAllowlist: the controller's variables the body may see (an exact name or a prefix ending
	// in "*"); DenyEnv are never passed.
	EnvAllowlist []string
	DenyEnv      []string
	// Supervisor is the supervisor's argv before RECORD_FD; empty is /proc/self/exe
	// agent-supervisor (the controller's own subcommand). Tests set their own binary.
	Supervisor []string
	// Tokens gives run tokens' values; nil refuses a session that names one.
	Tokens TokenSource
	// Unit is the unit launcher's layout (LauncherUnit).
	Unit UnitConfig
	// groupOnly makes the suite's defective launcher (kills only the body's process group), and
	// keepInputs the one that leaves a run's inputs after it (SuiteMutant).
	groupOnly  bool
	keepInputs bool
	// onStart, when set, is called once a run's unit has started (SuiteOnStart).
	onStart func()
	// manager is the unit launcher's service manager; nil dials the system bus on first use.
	manager unitManager
}

// Runner is the agent runner kind, with the development or the unit launcher.
type Runner struct {
	cfg Config
	mu  sync.Mutex
	bus unitManager
}

var _ runner.Runner = (*Runner)(nil)

// New checks cfg and returns its runner.
func New(cfg Config) (*Runner, error) {
	switch cfg.Launcher {
	case LauncherDevelopment:
		if !cfg.Unisolated {
			return nil, errors.New("agent runner: the development launcher runs every session as the controller's own user and isolates nothing; declare it with runner.agent.unisolated: true (CI and the lab-in-a-box only, ADR-0051 decision 9)")
		}
	case LauncherUnit:
		if cfg.Unisolated {
			return nil, errors.New("agent runner: unisolated: true names the development launcher; the unit launcher runs each session in its own unit as its profile's user")
		}
		if cfg.GatewayKeyFile != "" {
			return nil, errors.New("agent runner: the unit launcher takes no gateway_key_file: each profile's sealed key is loaded by its unit template, and the controller never reads an agent's key (ADR-0045 decision 6)")
		}
		if err := cfg.Unit.normalize(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("agent runner: launcher %q: want %s or %s", cfg.Launcher, LauncherDevelopment, LauncherUnit)
	}
	switch cfg.ContractVersion {
	case "", SpecVersion, SpecVersionPack:
	default:
		return nil, fmt.Errorf("agent runner: contract_version %q: want %s or %s", cfg.ContractVersion, SpecVersion, SpecVersionPack)
	}
	if len(cfg.Body) == 0 || !filepath.IsAbs(cfg.Body[0]) {
		return nil, errors.New("agent runner: body must start with an absolute program")
	}
	for _, a := range cfg.Body {
		if strings.ContainsRune(a, 0) {
			return nil, errors.New("agent runner: a body argument holds a NUL byte")
		}
	}
	if !gatewayRe.MatchString(cfg.GatewayURL) || len(cfg.GatewayURL) > 256 {
		return nil, errors.New("agent runner: gateway_url must be http(s)://host[:port] (the pinned gateway, never an engine)")
	}
	if cfg.Launcher == LauncherDevelopment && (cfg.GatewayKeyFile == "" || !filepath.IsAbs(cfg.GatewayKeyFile)) {
		return nil, errors.New("agent runner: gateway_key_file must be an absolute path")
	}
	for code, c := range cfg.ExitClasses {
		if code <= 0 || code > 255 {
			return nil, fmt.Errorf("agent runner: exit_classes has exit status %d, not 1 to 255", code)
		}
		switch c {
		case runner.BackendFault, runner.ConcurrencyLimited, runner.TurnFailed:
		default:
			// decision 6's table: an exit status is the source of these three only; the others
			// come from the end record (some corroborated by the gateway) or from the launcher
			return nil, fmt.Errorf("agent runner: exit status %d cannot be classed %s (an exit status maps to backend-fault, concurrency-limited or turn-failed)", code, c)
		}
	}
	for _, e := range cfg.EnvAllowlist {
		if e == "" || e == "*" || strings.ContainsAny(e, "=\x00") || strings.Contains(strings.TrimSuffix(e, "*"), "*") {
			return nil, fmt.Errorf("agent runner: env_allowlist entry %q is not a name or a name prefix ending in *", e)
		}
	}
	if cfg.RunDirBase == "" {
		cfg.RunDirBase = os.TempDir()
	}
	if !filepath.IsAbs(cfg.RunDirBase) {
		return nil, errors.New("agent runner: run_dir_base must be absolute")
	}
	if cfg.GatewayWait <= 0 {
		cfg.GatewayWait = DefaultGatewayWait
	}
	if cfg.MaxUsageBytes <= 0 {
		cfg.MaxUsageBytes = DefaultMaxUsageBytes
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if len(cfg.Supervisor) == 0 {
		cfg.Supervisor = []string{"/proc/self/exe", SupervisorCommand}
	}
	return &Runner{cfg: cfg, bus: cfg.manager}, nil
}

// MinStallTimeout is the shortest stall timeout a launcher with gateway wait w accepts: twice the
// wait plus one poll interval, so records that are merely late never stall a run (ADR-0051
// decision 10). controller check holds a configuration's limits to it.
func MinStallTimeout(w time.Duration) time.Duration {
	if w <= 0 {
		w = DefaultGatewayWait
	}
	return 2*w + pollInterval
}

func (r *Runner) minStall() time.Duration { return MinStallTimeout(r.cfg.GatewayWait) }

// run is one attempt in flight.
type run struct {
	root, in, out string
	tag           string
	started       time.Time
	dropsBefore   uint64
	sup           *osexec.Cmd
	// kill stops the run (the unit launcher: stop its unit) and cpu is its CPU time (the unit's
	// cgroup); nil under the development launcher, which signals its supervisor and scans /proc
	kill    func()
	cpu     func() uint64
	mu      sync.Mutex
	stopped string // "cancel", "ceiling", "stall", "resource"
}

func (h *run) stop(why string) {
	h.mu.Lock()
	first := h.stopped == ""
	if first {
		h.stopped = why
	}
	h.mu.Unlock()
	if h.kill != nil {
		if first {
			h.kill()
		}
		return
	}
	if h.sup != nil && h.sup.Process != nil {
		_ = h.sup.Process.Signal(syscall.SIGTERM)
	}
}

func (h *run) why() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stopped
}

// Run implements runner.Runner. It never returns a nil *Result.
func (r *Runner) Run(ctx context.Context, s runner.Session) (*runner.Result, error) {
	res := &runner.Result{}
	if s.ReportPath != "" {
		// an earlier attempt's report is not this one's
		if err := os.Remove(s.ReportPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return res, fmt.Errorf("%w: an earlier attempt's report copy: %v", errRefused, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return res, runner.Wrap(runner.KilledByController, fmt.Errorf("agent runner: not started: %w", err))
	}
	ceiling := s.Limits.Timeout
	if ceiling <= 0 {
		ceiling = DefaultCeiling
		if d, ok := ctx.Deadline(); ok {
			ceiling = min(ceiling, time.Until(d))
		}
	}
	sp, err := r.buildSpec(s, ceiling)
	if err != nil {
		return res, err // Internal: nothing started
	}
	if r.cfg.Launcher == LauncherUnit {
		if err := r.checkDeployed(sp.AgentKey, s.Servers); err != nil {
			return res, err
		}
		inputs, err := r.runTokens(s)
		if err != nil {
			return res, err
		}
		inputs["prompt"] = []byte(s.Prompt)
		if sp.Pack != nil {
			inputs[CredentialPack] = s.Pack.Data
		}
		return r.runUnit(ctx, sp, inputs, s.UsagePath, s.ReportPath, res, nil)
	}
	grants, pin, err := buildGrants(s)
	if err != nil {
		return res, err
	}
	key, err := r.readKey()
	if err != nil {
		return res, err
	}
	h := &run{root: filepath.Join(r.cfg.RunDirBase, s.RunID), tag: s.GatewayTag}
	h.in, h.out = filepath.Join(h.root, "in"), filepath.Join(h.root, "out")
	if err := os.Mkdir(h.root, 0o700); err != nil {
		return res, fmt.Errorf("%w: the run directory: %v", errRefused, err)
	}
	// Removal never follows a link: os.RemoveAll walks with openat and does not follow symbolic
	// links (ADR-0051 decision 8).
	defer os.RemoveAll(h.root)
	inputs, err := r.runTokens(s)
	if err != nil {
		return res, err
	}
	inputs["prompt"], inputs[runner.CredentialGatewayKey] = []byte(s.Prompt), key
	specJSON, err := json.Marshal(sp)
	if err != nil {
		return res, err
	}
	inputs["spec"] = specJSON
	if sp.Pack != nil {
		inputs[CredentialPack] = s.Pack.Data
	}
	if err := r.writeInputs(h, inputs, grants); err != nil {
		return res, err
	}
	env := r.environ(h, pin)
	logf, err := os.OpenFile(filepath.Join(h.root, "body.log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return res, fmt.Errorf("%w: the body's log: %v", errRefused, err)
	}
	defer logf.Close()
	rd, wr, err := os.Pipe()
	if err != nil {
		return res, err
	}
	defer rd.Close()
	argv := append(slices.Clone(r.cfg.Supervisor), "3")
	if r.cfg.groupOnly {
		argv = append(argv, "--group-only")
	}
	argv = append(append(argv, "--"), r.cfg.Body...)
	h.sup = osexec.Command(argv[0], argv[1:]...)
	h.sup.Env, h.sup.Dir = env, h.out
	h.sup.Stdout, h.sup.Stderr = logf, logf
	h.sup.ExtraFiles = []*os.File{wr}
	// Pdeathsig is per thread: the start and the wait run locked to one thread, so the supervisor
	// is told when the controller goes (it then ends the run), never when an idle thread exits.
	h.sup.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGTERM}
	if r.cfg.Gateway != nil {
		h.dropsBefore, _ = r.cfg.Gateway.Dropped(ctx)
	}
	exited := make(chan error, 1)
	startErr := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := h.sup.Start(); err != nil {
			startErr <- err
			return
		}
		startErr <- nil
		exited <- h.sup.Wait()
	}()
	if err := <-startErr; err != nil {
		wr.Close()
		return res, fmt.Errorf("%w: start the supervisor: %v", errRefused, err)
	}
	wr.Close()
	h.started = time.Now()
	monitorDone := make(chan struct{})
	go r.watch(ctx, h, sp, ceiling, exited, monitorDone)
	waitErr := <-exited
	close(monitorDone)
	end := time.Now()
	rec := readRecord(rd, waitErr)
	res.Stderr = tailFile(filepath.Join(h.root, "body.log"))
	copyReport(h.out, s.ReportPath)
	return r.conclude(ctx, h, sp, rec, end, s.UsagePath, res, nil)
}

// conclude reads a finished attempt's stream and answer and decides its class, under either
// launcher. res carries what the launcher already knows (the body's log tail); records, when not
// nil, gets the stream's records.
func (r *Runner) conclude(ctx context.Context, h *run, sp *spec, rec supervisorRecord, end time.Time, usagePath string, res *runner.Result, records *[]record) (*runner.Result, error) {
	raw, rerr := readBounded(filepath.Join(h.out, "usage.jsonl"), r.cfg.MaxUsageBytes)
	recs, why := parseStream(raw, r.cfg.MaxUsageBytes)
	if rerr != nil {
		recs, why = nil, "the usage stream is not a regular file"
	}
	answer, aerr := readBounded(filepath.Join(h.out, "answer"), r.cfg.MaxResponseBytes)
	if rec.Code != nil {
		res.ExitCode = *rec.Code
	} else {
		res.ExitCode = -1
	}
	usage := summary(recs, sp.Target.ModelRole)
	res.Usage = usage
	if id, ok := usage["session_id"].(string); ok {
		res.SessionID = id
	}
	if usagePath != "" {
		if data, err := json.Marshal(usage); err == nil {
			_ = os.WriteFile(usagePath, data, 0o600)
		}
	}
	if records != nil {
		*records = recs
	}
	var class runner.Class
	var detail string
	if rec.preset != nil {
		class, detail = *rec.preset, rec.detail
	} else {
		class, detail = r.classify(ctx, h, rec, recs, why, end)
	}
	if class == classOK {
		switch {
		case aerr != nil:
			class, detail = runner.Internal, "the answer is not a regular file"
		case int64(len(answer)) > r.cfg.MaxResponseBytes:
			class, detail = runner.Internal, fmt.Sprintf("the answer is larger than %d bytes", r.cfg.MaxResponseBytes)
		default:
			res.Response = string(answer)
			return res, nil
		}
	}
	err := fmt.Errorf("agent runner: %s (exit status %d): %s", detail, res.ExitCode, excerpt(res.Stderr))
	if hasSignal(recs, "backend_absent") {
		// the typed form of MarkAbsent: a hint that prompts the pool's own probe, never a verdict
		err = runner.MarkAbsent(err)
	}
	if class == runner.Internal {
		return res, err
	}
	return res, runner.Wrap(class, err)
}

// runTokens are the session's run tokens' values, by credential name, from the token source.
func (r *Runner) runTokens(s runner.Session) (map[string][]byte, error) {
	inputs := map[string][]byte{}
	for _, t := range s.RunTokens {
		if r.cfg.Tokens == nil {
			return nil, refuse("the session names run token %s and no token source is configured", t)
		}
		v, err := r.cfg.Tokens.RunToken(s.RunID, t)
		if err != nil {
			return nil, refuse("run token %s: %v", t, err)
		}
		inputs[t] = v
	}
	return inputs, nil
}

// classOK is classify's verdict on a session that succeeded.
const classOK runner.Class = -1

func (r *Runner) readKey() ([]byte, error) {
	b, err := readSecret(r.cfg.GatewayKeyFile)
	if err != nil {
		return nil, refuse("gateway_key_file: %v", err)
	}
	return b, nil
}

// readSecret reads a key file: a regular file (no link), at most maxKeyBytes, not empty; its
// value trimmed. The error never quotes the content.
func readSecret(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("cannot be opened")
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("is not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyBytes+1))
	v := strings.TrimSpace(string(b))
	if err != nil || len(b) > maxKeyBytes || v == "" {
		return nil, errors.New("is empty or too large")
	}
	return []byte(v), nil
}

func (r *Runner) writeInputs(h *run, inputs map[string][]byte, grants []byte) error {
	for _, d := range []string{h.in, h.out} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return fmt.Errorf("%w: %v", errRefused, err)
		}
	}
	write := func(path string, data []byte) error {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return fmt.Errorf("%w: %v", errRefused, err)
		}
		_, err = f.Write(data)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(inputs)) {
		if err := write(filepath.Join(h.in, name), inputs[name]); err != nil {
			return err
		}
	}
	return write(filepath.Join(h.root, "grants.json"), grants)
}

// environ is the body's environment: a fixed PATH and LANG, the allowed part of the controller's,
// then the contract's variables, which win. No key, token or prompt is ever in it.
func (r *Runner) environ(h *run, pin string) []string {
	own := map[string]string{
		"CREDENTIALS_DIRECTORY": h.in, "HNX_RUN_DIR": h.out, "HNX_GRANTS_FILE": filepath.Join(h.root, "grants.json"),
		"HNX_GRANTS_SHA256": pin, "HNX_GATEWAY_URL": r.cfg.GatewayURL,
	}
	env := map[string]string{"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"}
	for _, kv := range os.Environ() {
		name, v, _ := strings.Cut(kv, "=")
		if _, mine := own[name]; mine || slices.Contains(r.cfg.DenyEnv, name) || !covers(r.cfg.EnvAllowlist, name) {
			continue
		}
		env[name] = v
	}
	maps.Copy(env, own)
	out := make([]string, 0, len(env))
	for _, k := range slices.Sorted(maps.Keys(env)) {
		out = append(out, k+"="+env[k])
	}
	return out
}

func covers(allowlist []string, name string) bool {
	for _, e := range allowlist {
		if p, ok := strings.CutSuffix(e, "*"); ok {
			if strings.HasPrefix(name, p) {
				return true
			}
		} else if name == e {
			return true
		}
	}
	return false
}

// watch stops the run for a cancel, its ceiling, the stream's bound or a stall.
func (r *Runner) watch(ctx context.Context, h *run, sp *spec, ceiling time.Duration, exited <-chan error, done <-chan struct{}) {
	t := time.NewTicker(pollInterval)
	defer t.Stop()
	usage := filepath.Join(h.out, "usage.jsonl")
	stall := time.Duration(sp.Limits.StallTimeoutS * float64(time.Second))
	var last string
	mark, tick := time.Now(), time.Now()
	progress := 0
	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
			h.stop("cancel")
			return
		case <-t.C:
		}
		now := time.Now()
		elapsed := now.Sub(tick)
		tick = now
		if now.Sub(h.started) >= ceiling {
			h.stop("ceiling")
			return
		}
		if fi, err := os.Lstat(usage); err == nil && fi.Size() > r.cfg.MaxUsageBytes {
			h.stop("resource")
			return
		}
		if stall <= 0 {
			continue
		}
		seen, ok := r.progress(ctx, h, sp.Limits.Liveness, usage, &progress)
		switch {
		case !ok:
			// the gateway's records can be judged neither way: the stall timer is frozen,
			// neither advanced nor reset, and the ceiling still bounds the run (decision 10)
			mark = mark.Add(elapsed)
		case seen != last:
			last, mark = seen, now
		case now.Sub(mark) >= stall:
			h.stop("stall")
			return
		}
	}
}

// progress is the run's progress mark, or false while the gateway's records cannot be judged.
func (r *Runner) progress(ctx context.Context, h *run, liveness, usage string, best *int) (string, bool) {
	if liveness == "cpu" {
		if h.cpu != nil {
			return fmt.Sprintf("cpu:%d", h.cpu()), true
		}
		return fmt.Sprintf("cpu:%d", cpuTicks(h.sup.Process.Pid)), true
	}
	g := r.cfg.Gateway
	if g == nil {
		return "", false
	}
	// the watermark before the drop count: a record lost in between is then counted
	wm, err := g.Watermark(ctx)
	if err != nil || wm.Before(time.Now().Add(-r.cfg.GatewayWait)) {
		return "", false
	}
	dropped, err := g.Dropped(ctx)
	if err != nil || dropped > h.dropsBefore {
		return "", false
	}
	raw, _ := readBounded(usage, r.cfg.MaxUsageBytes)
	// the records are read only when the stream claims a new call: the gateway reads its whole
	// usage file for each read, and this runs at every poll
	if calls := countCalls(raw); calls > *best {
		recs, err := g.Records(ctx, h.tag, h.started.Add(-time.Second))
		if err != nil {
			return "", false
		}
		answered := 0
		for _, x := range recs {
			if x.Status == 200 {
				answered++
			}
		}
		*best = max(*best, min(calls, answered))
	}
	return fmt.Sprintf("progress:%d", *best), true
}

// readRecord is the supervisor's record of how the body ended, read from its pipe. A supervisor
// that did not exit 0, or a record that is not one, is lost (Internal).
func readRecord(rd io.Reader, waitErr error) supervisorRecord {
	raw, _ := io.ReadAll(io.LimitReader(rd, maxRecordBytes+1))
	if waitErr != nil || len(raw) > maxRecordBytes {
		return supervisorRecord{Lost: true}
	}
	var rec supervisorRecord
	if err := json.Unmarshal(raw, &rec); err != nil || (rec.Code == nil && rec.Signal == nil && !rec.Lost) {
		return supervisorRecord{Lost: true}
	}
	return rec
}

// classify is the attempt's class and why (ADR-0051 decisions 6 and 10): classOK for a session
// that succeeded.
func (r *Runner) classify(ctx context.Context, h *run, rec supervisorRecord, recs []record, why string, end time.Time) (runner.Class, string) {
	if len(rec.Survivors) > 0 {
		return runner.Internal, fmt.Sprintf("%d process(es) of the run survived its end", len(rec.Survivors))
	}
	if rec.Lost {
		return runner.Internal, "the supervisor's record of how the body ended was lost"
	}
	switch h.why() {
	case "cancel":
		return runner.KilledByController, "the controller stopped it (a cancel or the run's deadline)"
	case "ceiling":
		return runner.TimeoutCeiling, "the attempt's ceiling ended it"
	case "stall":
		return runner.Stalled, "no progress within stall_timeout_s"
	case "resource":
		return runner.ResourceLimit, fmt.Sprintf("the usage stream passed %d bytes", r.cfg.MaxUsageBytes)
	}
	if rec.Signal != nil {
		return runner.KilledExternally, fmt.Sprintf("signal %d the launcher did not send", *rec.Signal)
	}
	if why != "" {
		return runner.Internal, why
	}
	code := *rec.Code
	var endRec record
	if n := len(recs); n > 0 && recs[n-1].typ() == "end" {
		endRec = recs[n-1]
	}
	if endRec != nil {
		if b, ok := endRec["budget_exhausted"].(string); ok {
			if seen, ok := r.awaitRecords(ctx, h, end); ok && slices.ContainsFunc(seen, func(x GatewayRecord) bool {
				return x.Status == 403 && x.ErrorCode == "run_budget_exhausted" && !x.BudgetHeld
			}) {
				return runner.BudgetExhausted, "budget " + b + ", refused by the gateway"
			}
		}
		switch c, _ := endRec["class"].(string); c {
		case "ContextExceeded":
			if seen, ok := r.awaitRecords(ctx, h, end); ok && corroboratesContext(seen, codeContextExceeded, codeUpstreamRejected) {
				return runner.ContextExceeded, "corroborated by the gateway's 400 record"
			}
			if r.contextRefusalRecorded(ctx, h) {
				return runner.ContextExceeded, "corroborated by the gateway's 400 context_length_exceeded"
			}
			return runner.Internal, "ContextExceeded claimed, not corroborated by the gateway's records"
		case "ToolCallParse":
			return runner.ToolCallParse, "the end record's class"
		case "TurnCap":
			return runner.TurnCap, "the end record's class"
		case "Stalled":
			// the runtime's own no-progress timer (no chunk of a streamed reply within its window):
			// a fault of the environment the queue classes as stall, which a resubmit may fix
			return runner.Stalled, "the end record's class (the runtime saw no chunk within its window)"
		case "ConcurrencyLimited":
			return runner.ConcurrencyLimited, "the end record's class (never corroborated: the gateway records no 429)"
		}
	}
	if code == 0 {
		if endRec == nil {
			return runner.Internal, "a clean exit with no end record"
		}
		return classOK, "ok"
	}
	if c, ok := r.cfg.ExitClasses[code]; ok {
		return c, fmt.Sprintf("exit status %d, mapped", code)
	}
	return runner.Internal, fmt.Sprintf("exit status %d, not mapped", code)
}

// awaitRecords waits up to the gateway wait for the gateway's records to cover end, and returns
// them; false when they do not, or the gateway dropped records since the run started.
func (r *Runner) awaitRecords(ctx context.Context, h *run, end time.Time) ([]GatewayRecord, bool) {
	g := r.cfg.Gateway
	if g == nil {
		return nil, false
	}
	deadline := time.Now().Add(r.cfg.GatewayWait)
	for {
		// the watermark before the drop count: a record lost in between is then counted
		wm, werr := g.Watermark(ctx)
		if d, err := g.Dropped(ctx); err != nil || d > h.dropsBefore {
			return nil, false
		}
		if werr == nil && !wm.Before(end) {
			recs, err := g.Records(ctx, h.tag, h.started.Add(-time.Second))
			return recs, err == nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return nil, false
		}
		time.Sleep(pollInterval)
	}
}

// The gateway's codes of an upstream's 400: codeContextExceeded says the request does not fit the
// model's window; codeUpstreamRejected is any refusal (and what an older gateway records for a
// window too).
const (
	codeContextExceeded  = "context_length_exceeded"
	codeUpstreamRejected = "upstream_rejected"
)

// contextRefusalRecorded judges a ContextExceeded claim against a gateway that reports no
// watermark at all, so that nothing says its records are complete. Only the record that names the
// window counts then: it is proof the refusal happened, and the gateway writes its queued records
// before it answers a read. Dropped records still leave the claim unjudged.
func (r *Runner) contextRefusalRecorded(ctx context.Context, h *run) bool {
	g := r.cfg.Gateway
	if g == nil {
		return false
	}
	deadline := time.Now().Add(r.cfg.GatewayWait)
	for {
		if d, err := g.Dropped(ctx); err != nil || d > h.dropsBefore {
			return false
		}
		// a gateway that does report a watermark is judged by it (awaitRecords), never here
		if wm, err := g.Watermark(ctx); err != nil || !wm.IsZero() {
			return false
		}
		recs, err := g.Records(ctx, h.tag, h.started.Add(-time.Second))
		if err != nil {
			return false
		}
		if corroboratesContext(recs, codeContextExceeded) {
			return true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		time.Sleep(pollInterval)
	}
}

// corroboratesContext: a 400 record with one of codes, later than every answered call of the run.
func corroboratesContext(recs []GatewayRecord, codes ...string) bool {
	lastOK, rejected := -1, -1
	for i, x := range recs {
		if x.Status == 200 {
			lastOK = i
		}
		if x.Status == 400 && slices.Contains(codes, x.ErrorCode) {
			rejected = i
		}
	}
	return rejected >= 0 && rejected > lastOK
}

func hasSignal(recs []record, name string) bool {
	return slices.ContainsFunc(recs, func(x record) bool { return x.typ() == "signal" && x["signal"] == name })
}

func tailFile(path string) string {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > maxStderrBytes {
		_, _ = f.Seek(fi.Size()-maxStderrBytes, io.SeekStart)
	}
	b, _ := io.ReadAll(io.LimitReader(f, maxStderrBytes))
	return string(b)
}

func excerpt(s string) string {
	// the text was written by a session's body: no control character but a line break or a tab
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r >= ' ' && r != 0x7f {
			return r
		}
		return -1
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > maxErrorExcerpt {
		s = "..." + s[len(s)-maxErrorExcerpt:]
	}
	return s
}
