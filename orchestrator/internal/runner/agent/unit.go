// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/pathin"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// The unit launcher's layout (ADR-0051 decisions 7 and 8). The deploy renders the templates
// (RenderUnits) to these paths, and the controller writes and reads under them.
const (
	// UnitPrefix names every profile's template, user and group: hnx-agent-<slug>.
	UnitPrefix = "hnx-agent-"
	// DefaultInputRoot holds each run's inputs, <run id>/in/<name>, controller-owned 0600: the
	// template's LoadCredential= lines copy them into the run's $CREDENTIALS_DIRECTORY.
	DefaultInputRoot = "/var/lib/orchestrator/runs"
	// DefaultOutputRoot holds each profile's output root, <slug>/, root:hnx-agent-<slug> 2770,
	// and in it each run's <run id>/ directory ($HNX_RUN_DIR).
	DefaultOutputRoot = "/var/lib/hnx-agent"
	// DefaultConfigRoot holds each profile's deploy-rendered grants file, <slug>/grants.json.
	DefaultConfigRoot = "/etc/hnx-agent"
	// DefaultCredStore holds each profile's host-sealed gateway key,
	// hnx-agent-<slug>.gateway-key (systemd-creds encrypt --name=gateway-key), root-only.
	DefaultCredStore = "/etc/credstore.encrypted"
	// CredentialActivityToken names the optional sealed credential
	// hnx-agent-<slug>.activity-token: the runner body's bearer token for the status hub's push
	// ingest (RenderConfig.ActivityToken). A deploy that sets it seals it for every profile, the
	// service manager refusing to start a unit whose credential file is missing.
	CredentialActivityToken = "activity-token"
	// unitEndGrace bounds how long a stopped unit may take to end before the run is given up as
	// Internal (the template's TimeoutStopSec= is well inside it).
	unitEndGrace = 60 * time.Second
)

// InputNames are the run inputs the contract defines (ADR-0051 decision 8), each one
// LoadCredential= line of the template. The controller writes every one of them, a run token it
// did not issue as an empty file, because the service manager refuses to start a unit whose
// credential file is missing; the spec names only the tokens that were issued.
var InputNames = []string{"spec", "prompt", runner.RunTokenGateway, runner.RunTokenBroker}

// CredentialPack is the input that holds the recorded pack; a run has it only for a provider that
// claims contract 1.1.
const CredentialPack = "pack"

// inputNames are the inputs a run of this runner has: its unit template loads each one.
func (r *Runner) inputNames() []string {
	return inputNames(r.cfg.ContractVersion == SpecVersionPack)
}

func inputNames(pack bool) []string {
	if pack {
		return append(slices.Clone(InputNames), CredentialPack)
	}
	return InputNames
}

// UnitConfig is the unit launcher's layout; an empty field is its default.
type UnitConfig struct {
	InputRoot  string
	OutputRoot string
	// ConfigRoot holds the deploy's grants files, which a session's servers must match.
	ConfigRoot string
	// CgroupRoot is where the cgroup tree is mounted ("" is /sys/fs/cgroup).
	CgroupRoot string
}

func (u *UnitConfig) normalize() error {
	if u.InputRoot == "" {
		u.InputRoot = DefaultInputRoot
	}
	if u.OutputRoot == "" {
		u.OutputRoot = DefaultOutputRoot
	}
	if u.ConfigRoot == "" {
		u.ConfigRoot = DefaultConfigRoot
	}
	if u.CgroupRoot == "" {
		u.CgroupRoot = "/sys/fs/cgroup"
	}
	for _, p := range []string{u.InputRoot, u.OutputRoot, u.ConfigRoot, u.CgroupRoot} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return fmt.Errorf("agent runner: unit path %q must be absolute and clean", p)
		}
	}
	if pathin.Under(u.InputRoot, u.OutputRoot) || pathin.Under(u.OutputRoot, u.InputRoot) {
		return errors.New("agent runner: the unit launcher's input and output roots must not nest: a run's uid must never see another run's inputs")
	}
	return nil
}

// UnitName is a run's unit: an instance of its profile's template named by the run id, the only
// shape the polkit rule lets the controller start or stop.
func UnitName(slug, runID string) string {
	return UnitPrefix + slug + "@" + runID + ".service"
}

// manager is the service manager the unit launcher talks to, dialled on first use.
func (r *Runner) manager() (unitManager, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.bus != nil {
		return r.bus, nil
	}
	b, err := dialSystemd()
	if err != nil {
		return nil, err
	}
	b.sysRoot = r.cfg.Unit.CgroupRoot
	r.bus = b
	return b, nil
}

// runUnit runs one attempt as its profile's unit (ADR-0051 decisions 7, 8 and 10): it writes the
// inputs the template loads as credentials, makes the run's output directory, starts the unit,
// stops it for a cancel, the ceiling, a stall or the stream's bound, reads how it ended from the
// service manager before the manager collects it, and removes both directories.
func (r *Runner) runUnit(ctx context.Context, sp *spec, inputs map[string][]byte, usagePath, reportPath string, res *runner.Result, records *[]record) (*runner.Result, error) {
	m, err := r.manager()
	if err != nil {
		return res, refuse("the unit launcher: %v", err)
	}
	unit := UnitName(sp.AgentKey, sp.RunID)
	inRoot := filepath.Join(r.cfg.Unit.InputRoot, sp.RunID)
	outDir := filepath.Join(r.cfg.Unit.OutputRoot, sp.AgentKey, sp.RunID)
	if err := os.Mkdir(inRoot, 0o700); err != nil {
		return res, fmt.Errorf("%w: the run's input directory: %v", errRefused, err)
	}
	// Removal never follows a link (os.RemoveAll walks with openat), and runs whatever happens
	// next; a controller that crashed leaves both directories to Sweep.
	if !r.cfg.keepInputs {
		defer os.RemoveAll(inRoot)
	}
	specJSON, err := json.Marshal(sp)
	if err != nil {
		return res, err
	}
	in := map[string][]byte{"spec": specJSON}
	for k, v := range inputs {
		in[k] = v
	}
	if err := writeInputDir(filepath.Join(inRoot, "in"), in, r.inputNames()); err != nil {
		return res, err
	}
	if err := os.Mkdir(outDir, 0o700); err != nil {
		return res, fmt.Errorf("%w: the run's output directory (is the profile's output root deployed?): %v", errRefused, err)
	}
	defer os.RemoveAll(outDir)
	// The mode is set, never inherited: the controller runs under UMask=0077 (decision 8).
	if err := os.Chmod(outDir, 0o770|os.ModeSetgid); err != nil {
		return res, fmt.Errorf("%w: the run's output directory: %v", errRefused, err)
	}
	ended, unwatch, err := m.Watch(unit)
	if err != nil {
		return res, refuse("watch %s: %v", unit, err)
	}
	defer unwatch()
	h := &run{root: inRoot, in: filepath.Join(inRoot, "in"), out: outDir, tag: sp.GatewayTag}
	h.kill = func() {
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = m.Stop(sctx, unit)
	}
	h.cpu = func() uint64 {
		v, _ := m.CPU(ctx, unit)
		return v
	}
	if r.cfg.Gateway != nil {
		h.dropsBefore, _ = r.cfg.Gateway.Dropped(ctx)
	}
	if err := m.Start(ctx, unit); err != nil {
		return res, refuse("the service manager did not start %s: %v", unit, err)
	}
	h.started = time.Now()
	if r.cfg.onStart != nil {
		r.cfg.onStart()
	}
	ceiling := time.Duration(sp.Limits.TimeoutS * float64(time.Second))
	monitorDone := make(chan struct{})
	watched := make(chan struct{})
	go func() { defer close(watched); r.watch(ctx, h, sp, ceiling, nil, monitorDone) }()
	var ue unitEnd
	var seen bool
	giveUp := time.NewTimer(ceiling + unitEndGrace)
	defer giveUp.Stop()
	select {
	case ue, seen = <-ended:
	case <-giveUp.C:
		h.stop("ceiling")
		select {
		case ue, seen = <-ended:
		case <-time.After(unitEndGrace):
		}
	}
	close(monitorDone)
	<-watched // nothing of the run's watch acts after the run
	// The unit's own stdout and stderr go to the journal, which the controller does not read. A body
	// that has something to say about why a turn failed writes it to body.log in its run directory
	// (bounded and scrubbed by the body; read here bounded again, without following a link), and it
	// ends up in the run's error text, so the run record says why and not only "exit status 1".
	res.Stderr = tailFile(filepath.Join(outDir, "body.log"))
	copyReport(outDir, reportPath) // before the run's directory goes
	return r.conclude(ctx, h, sp, unitRecord(ue, seen, h.why()), time.Now(), usagePath, res, records)
}

// unitRecord turns how a unit ended into the launcher's record (ADR-0051 decision 10's table).
// The run's own stop reason wins (the controller stopped it); otherwise an OOM kill is
// ResourceLimit, the RuntimeMaxSec= backstop TimeoutCeiling, a signal the launcher did not send
// KilledExternally, an exit its status, and anything else (a unit that never ran its body, an
// end the manager's signals never showed) Internal.
func unitRecord(ue unitEnd, seen bool, stoppedFor string) supervisorRecord {
	preset := func(c runner.Class, detail string) supervisorRecord {
		return supervisorRecord{preset: &c, detail: detail}
	}
	if stoppedFor != "" {
		sig := int(syscall.SIGTERM)
		return supervisorRecord{Signal: &sig, Stopped: true} // classify reads the stop's reason
	}
	if !seen {
		return preset(runner.Internal, "the run's unit ended and the service manager's record of how was not seen")
	}
	switch ue.Result {
	case "oom-kill":
		return preset(runner.ResourceLimit, "the kernel's OOM killer ended the run's unit (MemoryMax=)")
	case "timeout":
		return preset(runner.TimeoutCeiling, "the unit's RuntimeMaxSec= backstop ended it")
	}
	switch ue.Code {
	case cldExited:
		c := int(ue.Status)
		return supervisorRecord{Code: &c}
	case cldKilled, cldDumped:
		s := int(ue.Status)
		return supervisorRecord{Signal: &s}
	}
	return preset(runner.Internal, fmt.Sprintf("the run's unit ended %q before its body ran", ue.Result))
}

// checkDeployed refuses a session whose servers the deploy's grants file does not hold exactly:
// a profile recompiled or a catalog changed without a re-render (decision 3's staleness check,
// made per server). The controller reads the file as a member of the profile's group.
func (r *Runner) checkDeployed(slug string, servers map[string]runner.Server) error {
	if len(servers) == 0 {
		return nil
	}
	path := filepath.Join(r.cfg.Unit.ConfigRoot, slug, "grants.json")
	data, err := readBounded(path, 1<<20)
	if err != nil || len(data) > 1<<20 {
		return refuse("the deployed grants file %s cannot be read: render and install the profile's units (hnx gen agent-units)", path)
	}
	var g grantsFile
	if err := json.Unmarshal(data, &g); err != nil || g.Profile != slug {
		return refuse("the deployed grants file %s is not profile %s's", path, slug)
	}
	for id, sv := range servers {
		d, ok := g.Servers[id]
		kind := sv.Kind
		if kind == "" {
			kind = id
		}
		if !ok || d.Kind != kind || d.URL != sv.URL || d.Command != sv.Command || !slices.Equal(d.Args, sv.Args) || !maps.Equal(d.Env, sv.Env) {
			return refuse("server %s is not in the deployed grants file as the profile now grants it: the profile or the catalog changed since the deploy rendered %s (re-render: hnx gen agent-units)", id, path)
		}
	}
	return nil
}

// writeInputDir writes each input as a 0600 file the controller owns in a new 0700 directory.
func writeInputDir(dir string, inputs map[string][]byte, names []string) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return fmt.Errorf("%w: %v", errRefused, err)
	}
	for _, name := range names {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return fmt.Errorf("%w: %v", errRefused, err)
		}
		_, err = f.Write(inputs[name])
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	for name := range inputs {
		if !slices.Contains(names, name) {
			return refuse("input %q is not one the contract names", name)
		}
	}
	return nil
}

// cgroupCPU is a cgroup's CPU time in microseconds (cpu.stat usage_usec).
func cgroupCPU(root, cg string) (uint64, error) {
	if root == "" {
		root = "/sys/fs/cgroup"
	}
	data, err := os.ReadFile(filepath.Join(root, filepath.Clean("/"+cg), "cpu.stat"))
	if err != nil {
		return 0, err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "usage_usec "); ok {
			return strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		}
	}
	return 0, errors.New("cpu.stat has no usage_usec")
}

// Sweep clears what runs left behind when a controller ended without finishing them (a crash, a
// kill): for each run directory under the output root it stops the run's unit if the service
// manager still has it, then removes the directory; then it removes every run's input directory.
// serve calls it once, before the pool admits a job, so no run of this process is in flight. Only
// the unit launcher sweeps: the development launcher's run root may be shared. Removal never
// follows a link. It returns one error per run it could not clear.
func (r *Runner) Sweep(ctx context.Context) []error {
	if r.cfg.Launcher != LauncherUnit {
		return nil
	}
	var problems []error
	m, err := r.manager()
	if err != nil {
		return []error{fmt.Errorf("the unit launcher: %w", err)}
	}
	profiles, err := os.ReadDir(r.cfg.Unit.OutputRoot)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		problems = append(problems, fmt.Errorf("the output root: %w", err))
	}
	for _, p := range profiles {
		if !p.IsDir() || !slugRe.MatchString(p.Name()) {
			continue
		}
		dir := filepath.Join(r.cfg.Unit.OutputRoot, p.Name())
		runs, err := os.ReadDir(dir)
		if err != nil {
			problems = append(problems, fmt.Errorf("profile %s's output root: %w", p.Name(), err))
			continue
		}
		for _, e := range runs {
			if !runIDRe.MatchString(e.Name()) {
				continue
			}
			unit := UnitName(p.Name(), e.Name())
			if loaded, err := m.Loaded(ctx, unit); err != nil {
				problems = append(problems, fmt.Errorf("run %s: %w", e.Name(), err))
				continue
			} else if loaded {
				if err := m.Stop(ctx, unit); err != nil {
					problems = append(problems, fmt.Errorf("stop %s: %w", unit, err))
					continue
				}
			}
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				problems = append(problems, fmt.Errorf("run %s: %w", e.Name(), err))
			}
		}
	}
	runs, err := os.ReadDir(r.cfg.Unit.InputRoot)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		problems = append(problems, fmt.Errorf("the input root: %w", err))
	}
	for _, e := range runs {
		if runIDRe.MatchString(e.Name()) {
			if err := os.RemoveAll(filepath.Join(r.cfg.Unit.InputRoot, e.Name())); err != nil {
				problems = append(problems, fmt.Errorf("run %s's inputs: %w", e.Name(), err))
			}
		}
	}
	return problems
}

// Outcome is one attempt as the agent-runner suite reads it (RunPrepared).
type Outcome struct {
	Class    string           `json:"class"` // "" for a session that succeeded
	Answer   *string          `json:"answer"`
	Records  []map[string]any `json:"records"`
	ExitCode *int             `json:"exit_code"`
	Detail   string           `json:"detail"`
	// Report is the launcher's copy of the run's report file, null when it left none.
	Report []byte `json:"report"`
}

// RunPrepared runs one attempt from a session spec the caller wrote, under the unit launcher: the
// agent-runner suite's entry (conformance/fakes/agent_runner_unit.py), which plays the controller
// with specs of its own, the refused ones included. The spec is decoded strictly and checked as
// the launcher checks its own (a server command, an unknown key, another gateway: refused before
// anything starts). inputs are the run's other inputs by credential name; a gateway key is never
// one of them, because the unit loads its profile's sealed key itself.
func (r *Runner) RunPrepared(ctx context.Context, specJSON []byte, inputs map[string][]byte, reportPath string) Outcome {
	res := &runner.Result{ExitCode: -1}
	var recs []record
	var out Outcome
	if r.cfg.Launcher != LauncherUnit {
		return Outcome{Class: runner.Internal.String(), Detail: "RunPrepared runs the unit launcher only"}
	}
	sp, err := r.decodeSpec(specJSON)
	if err == nil {
		if _, ok := inputs[runner.CredentialGatewayKey]; ok {
			err = refuse("a gateway key is never a run input under the unit launcher")
		}
	}
	if err == nil {
		res, err = r.runUnit(ctx, sp, inputs, "", reportPath, res, &recs)
	}
	if err != nil {
		out.Class, out.Detail = runner.ClassOf(err).String(), err.Error()
	} else {
		out.Answer = &res.Response
	}
	if res.ExitCode >= 0 {
		c := res.ExitCode
		out.ExitCode = &c
	}
	for _, x := range recs {
		out.Records = append(out.Records, map[string]any(x))
	}
	if reportPath != "" {
		// no copy is no report file; the copy is the launcher's own
		if data, err := os.ReadFile(reportPath); err == nil {
			out.Report = data
		}
	}
	return out
}

// decodeSpec is a caller's session spec, decoded strictly and held to the launcher's rules.
func (r *Runner) decodeSpec(data []byte) (*spec, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var sp spec
	if err := dec.Decode(&sp); err != nil {
		return nil, refuse("the session spec does not decode as a session spec: %v", err)
	}
	if err := r.checkSpec(&sp); err != nil {
		return nil, err
	}
	return &sp, nil
}
