// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/accept"
	"github.com/homelab-next/homelab-next/orchestrator/internal/api"
	"github.com/homelab-next/homelab-next/orchestrator/internal/backends"
	"github.com/homelab-next/homelab-next/orchestrator/internal/config"
	"github.com/homelab-next/homelab-next/orchestrator/internal/grants"
	"github.com/homelab-next/homelab-next/orchestrator/internal/inference"
	"github.com/homelab-next/homelab-next/orchestrator/internal/lessons"
	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/prompt"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runauth"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	agentrunner "github.com/homelab-next/homelab-next/orchestrator/internal/runner/agent"
	execrunner "github.com/homelab-next/homelab-next/orchestrator/internal/runner/exec"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner/perprofile"
)

// quotedValue is a value a YAML error quotes.
var quotedValue = regexp.MustCompile("`[^`]*`")

// site is a configuration and everything loaded from the files it names: what check judges and
// serve runs. Loading it opens no database, binds no port, reaches no network and reads no secret
// file's contents (the tokens file, which holds digests only, is read).
type site struct {
	cfg      config.Config
	dir      string // the configuration's directory: relative paths in it are read from here
	opts     profile.LoadOptions
	profiles *profile.Registry
	catalog  *grants.Catalog
	lessons  *lessons.Index
	// profileSystems maps an agent key to its canonical systems (profile_systems_file); nil = none.
	profileSystems map[string][]string
	// contracts are the dispatch prompt's contracts, loaded once (Config.PromptContractTexts).
	contracts []string
	// acceptance are the profiles' acceptance contracts by agent key (acceptance_dir).
	acceptance map[string]*accept.Contract
	runner     runner.Runner
	// tokens holds the runs' tokens, which the agent runner delivers; its keys are read at serve.
	tokens *runauth.Source
	notes  []string
}

// path is p read relative to the configuration's directory; "" stays "".
func (s *site) path(p string) string { return resolveIn(s.dir, p) }

// resolveIn resolves a path the configuration names against the configuration's directory.
func resolveIn(dir, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}

// loadStoreConfig loads only the configuration file itself, for the commands that open the store
// and nothing else (serve --migrate-only, migration-status): none of the files, secrets, profiles
// or runners a serving controller checks. It returns the configuration and its directory.
func loadStoreConfig(path string) (config.Config, string, error) {
	if path == "" {
		return config.Config{}, "", fmt.Errorf("%w: --config is required", errUnreadable)
	}
	if _, err := os.Stat(path); err != nil {
		return config.Config{}, "", fmt.Errorf("%w: the configuration file: %v", errUnreadable, errors.Unwrap(err))
	}
	cfg, err := config.Load(path)
	if err != nil {
		return config.Config{}, "", fmt.Errorf("config: %w", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return config.Config{}, "", fmt.Errorf("%w: %v", errUnreadable, err)
	}
	return cfg, filepath.Dir(abs), nil
}

// errUnreadable marks a file or directory the configuration names that is missing or cannot be
// read at all: exit 2. One that is there but wrong (a directory where a file belongs, content
// its loader refuses, a mode that is too open) is a problem: exit 1.
var errUnreadable = errors.New("unreadable")

// loadSite reads the configuration at path and every file it names, and returns each problem
// found, one per entry. A problem that stops the rest (the configuration itself) is the only one.
func loadSite(path string) (*site, []error) {
	if path == "" {
		return nil, []error{fmt.Errorf("%w: --config is required", errUnreadable)}
	}
	if _, err := os.Stat(path); err != nil {
		return nil, []error{fmt.Errorf("%w: the configuration file: %v", errUnreadable, errors.Unwrap(err))}
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, []error{fmt.Errorf("config: %w", err)}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, []error{fmt.Errorf("%w: %v", errUnreadable, err)}
	}
	s := &site{cfg: cfg, dir: filepath.Dir(abs), notes: cfg.Notices}
	var problems []error

	opts, opaque, err := cfg.ProfileLoadOptions(s.dir)
	if err != nil {
		problems = append(problems, fmt.Errorf("profiles: %w", err))
	} else {
		s.opts = opts
		for _, k := range opaque {
			s.notes = append(s.notes, "profile extension "+k+" is carried opaque (unchecked)")
		}
		if cfg.ProfilesDir == "" {
			problems = append(problems, errors.New("config: profiles_dir is required"))
		} else if reg, err := profile.LoadRegistry(s.path(cfg.ProfilesDir), opts); err != nil {
			problems = append(problems, fmt.Errorf("profiles: %w", err))
		} else {
			s.profiles = reg
			s.notes = append(s.notes, reg.Notices()...)
		}
	}
	if cfg.GrantsCatalog != "" {
		if cat, err := grants.LoadCatalog(s.path(cfg.GrantsCatalog), cfg.Zones()); err != nil {
			problems = append(problems, fmt.Errorf("grants catalog: %w", err))
		} else {
			s.catalog = cat
		}
	}
	if s.profiles != nil && (cfg.GrantsCatalog == "" || s.catalog != nil) {
		if err := s.profiles.CheckGrants(s.catalog); err != nil {
			problems = append(problems, joined("grants", err)...)
		}
	}
	if lp, rp, err := cfg.Registers(); err != nil {
		problems = append(problems, fmt.Errorf("config: %w", err))
	} else if lp != "" {
		if ix, err := lessons.LoadConfiguredWith(s.path(lp), s.path(rp), lessons.Options{UnfixedStatuses: cfg.LessonsUnfixedStatuses}); err != nil {
			problems = append(problems, fmt.Errorf("registers: %w", err))
		} else {
			s.lessons = ix
		}
	}
	if cfg.ProfileSystemsFile != "" {
		if ps, err := lessons.LoadProfileSystems(s.path(cfg.ProfileSystemsFile)); err != nil {
			problems = append(problems, fmt.Errorf("profile_systems_file: %w", err))
		} else {
			s.profileSystems = ps
			if s.profiles != nil {
				for _, k := range slices.Sorted(maps.Keys(ps)) {
					if _, err := s.profiles.Resolve(k); err != nil {
						s.notes = append(s.notes, "profile_systems_file lists agent key "+k+", which has no profile")
					}
				}
			}
		}
	}
	if cfg.ReferenceFactsFile != "" {
		// a notice, not a problem: a run goes on without facts, and its record says so
		if _, err := lessons.LoadFacts(s.path(cfg.ReferenceFactsFile)); err != nil {
			s.notes = append(s.notes, fmt.Sprintf("reference_facts_file cannot be used, prompts carry no reference facts: %v", err))
		}
		for _, k := range cfg.ReferenceFactsAgents {
			if len(s.profileSystems[k]) == 0 {
				s.notes = append(s.notes, "reference_facts_agents lists "+k+", which profile_systems_file gives no system: it gets no facts")
			}
		}
	}
	if cfg.KeyringDir != "" {
		if fi, err := os.Stat(s.path(cfg.KeyringDir)); err != nil {
			problems = append(problems, fmt.Errorf("keyring_dir: %w", err))
		} else if !fi.IsDir() {
			problems = append(problems, fmt.Errorf("keyring_dir %s is not a directory", cfg.KeyringDir))
		}
	}
	if c, err := cfg.PromptContractTexts(s.dir, prompt.DefaultContracts()); err != nil {
		problems = append(problems, fmt.Errorf("prompt contracts: %w", err))
	} else {
		s.contracts = c
	}
	if cfg.AcceptanceDir != "" {
		if m, err := accept.Load(s.path(cfg.AcceptanceDir)); err != nil {
			problems = append(problems, err)
		} else {
			s.acceptance = m
			if s.profiles != nil {
				for _, key := range slices.Sorted(maps.Keys(m)) {
					if _, err := s.profiles.Resolve(key); err != nil {
						problems = append(problems, fmt.Errorf("acceptance_dir: %s.yml names no registered profile", key))
					}
				}
			}
		}
	}
	if cfg.APIAuth.On() {
		// read as serve reads it, every entry and unknown keys refused: a file the controller
		// would not start on is found before anything is reloaded or restarted
		path := s.path(cfg.APIAuth.TokensFile)
		err := checkSecretFile(path)
		if err == nil {
			_, err = api.LoadAuthenticator(path)
		}
		switch {
		case errors.Is(err, errUnreadable):
			problems = append(problems, fmt.Errorf("api_auth.tokens_file: %w", err))
		case err != nil:
			// a YAML type error quotes the value it choked on: a token pasted where its digest
			// belongs is never printed
			problems = append(problems, fmt.Errorf("api_auth.tokens_file: %s", quotedValue.ReplaceAllString(err.Error(), "`...`")))
		}
	}
	if cfg.LockPath != "" && anyInterlock(cfg.Backends) {
		if err := checkLockDir(cfg.LockPath); err != nil {
			problems = append(problems, fmt.Errorf("lock_path: %w", err))
		}
	}
	if cfg.Events.ForwarderURL != "" && cfg.Events.TokenFile != "" {
		if err := checkSecretFile(cfg.Events.TokenFile); err != nil {
			problems = append(problems, fmt.Errorf("events.token_file: %w", err))
		}
	}
	for _, name := range secretEnv(cfg) {
		// a name every facts command or session gets anyway would hand them the secret, and a
		// session variable would be overwritten in the session by the runner's own value
		if slices.Contains(profile.BaseFactsEnv, name) || slices.Contains(execrunner.SessionVariables, name) ||
			slices.Contains(agentrunner.ContractVariables, name) {
			what := name
			if name == cfg.Events.TokenEnv {
				what = "events.token_env " + name
			}
			problems = append(problems, fmt.Errorf("%s is a variable every facts command or session is given: name that secret's variable otherwise", what))
		}
		if e, ok := execrunner.Covers(cfg.Runner.EnvAllowlist, name); ok {
			problems = append(problems, fmt.Errorf("runner.env_allowlist: entry %q covers %s, which holds a secret the controller reads; it is never passed to a session, so list the variables sessions need by name", e, name))
		}
		// a facts command's output goes into the prompt, so a secret it is given can reach a
		// session's answer, and the cloud leg's model
		for _, fname := range slices.Sorted(maps.Keys(cfg.FactsCommands)) {
			if slices.Contains(cfg.FactsCommands[fname].Env, name) {
				problems = append(problems, fmt.Errorf("facts_commands.%s.env names %s, which holds a secret the controller reads: a facts command's output goes into the prompt", fname, name))
			}
		}
	}
	if cfg.Runner.UsesAgent() {
		problems = append(problems, agentSiteProblems(cfg)...)
	}
	if s.profiles != nil {
		sel, notes := selectionProblems(cfg, s.profiles.All())
		problems = append(problems, sel...)
		s.notes = append(s.notes, notes...)
	}
	if s.profiles != nil {
		pp, notes := packProblems(s, s.profiles.All())
		problems = append(problems, pp...)
		s.notes = append(s.notes, notes...)
	}
	s.tokens = runauth.NewSource()
	problems = append(problems, checkRunKeys(cfg)...)
	if r, err := newRunner(cfg, s.tokens); err != nil {
		problems = append(problems, fmt.Errorf("runner: %w", err))
	} else if r == nil {
		s.notes = append(s.notes, "runner.kind is not set: this configuration loads but cannot serve")
	} else {
		s.runner = r
	}
	// The pool's own settings, checked as serve checks them, with no runner started and no store.
	if s.runner != nil {
		if _, err := buildPool(cfg, s.runner, nil, nil); err != nil {
			problems = append(problems, fmt.Errorf("backends: %w", err))
		}
	}
	return s, problems
}

// joined splits an errors.Join into one problem per error.
func joined(prefix string, err error) []error {
	var out []error
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range j.Unwrap() {
			out = append(out, fmt.Errorf("%s: %w", prefix, e))
		}
		return out
	}
	return []error{fmt.Errorf("%s: %w", prefix, err)}
}

// checkRunKeys reads the run-token and usage keys as serve will, so that check refuses what
// serve would: a file that cannot be read, a variable that is not set, a key too short.
func checkRunKeys(cfg config.Config) []error {
	var problems []error
	for _, ref := range cfg.SecretRefs() {
		if ref.File != "" {
			if err := checkSecretFile(ref.File); err != nil {
				problems = append(problems, fmt.Errorf("run_tokens/run_usage key file %s: %w", ref.File, err))
			}
		}
	}
	if len(problems) > 0 {
		return problems
	}
	if _, err := runauth.Load(cfg.RunTokens, os.LookupEnv); err != nil {
		problems = append(problems, err)
	}
	if u := cfg.RunUsage; u != nil {
		if _, err := runauth.Read(u.Key, os.LookupEnv); err != nil {
			problems = append(problems, fmt.Errorf("run_usage.key: %w", err))
		}
	}
	return problems
}

// checkSecretFile checks a secret file without reading it: set, a regular file (no link), and one
// this process may open for reading.
func checkSecretFile(path string) error {
	if path == "" {
		return errors.New("not set")
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%w: cannot be read: %v", errUnreadable, errors.Unwrap(err))
	}
	if !fi.Mode().IsRegular() {
		return errors.New("is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%w: cannot be opened: %v", errUnreadable, errors.Unwrap(err))
	}
	return f.Close()
}

// anyInterlock reports whether a backend the pool dispatches to serialises through lock_path.
func anyInterlock(b config.Backends) bool {
	local, _ := backends.FromConfig(b)
	for _, l := range local {
		if l.NeedsInterlock {
			return true
		}
	}
	return false
}

// checkLockDir refuses the interlock's directory when it is missing or anyone but its owner may
// write it: the interlock refuses a lock file there, and every local attempt on an interlocked
// backend would then fail unclassified, so the controller refuses to start instead.
func checkLockDir(lockPath string) error {
	dir := filepath.Dir(lockPath)
	// Lstat: a link would name a directory whose owner and mode this check never saw.
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("%w: its directory cannot be read: %v", errUnreadable, errors.Unwrap(err))
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("its directory is a symbolic link: name the directory itself")
	}
	if !fi.IsDir() {
		return errors.New("its directory is not a directory")
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("its directory is writable by group or others (mode %04o): keep the lock file in the service's own runtime directory", fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if uid := int(st.Uid); uid != 0 && uid != os.Geteuid() {
			return fmt.Errorf("its directory is owned by uid %d, neither the controller's user nor root: that owner could replace the lock file", uid)
		}
	}
	return nil
}

// secretEnv are the environment variables the controller reads secrets from: never passed to a
// session, whatever runner.env_allowlist says.
func secretEnv(cfg config.Config) []string {
	var out []string
	if cfg.Events.TokenEnv != "" {
		out = append(out, cfg.Events.TokenEnv)
	}
	for _, ref := range cfg.SecretRefs() {
		if ref.Env != "" {
			out = append(out, ref.Env)
		}
	}
	return out
}

// agentSiteProblems are the agent runner's rules a configuration's other blocks must meet: every
// backend an agent session may run on has a model role (a slug: the backend's home under
// runner.kind agent, its entry of runner.agent.model_roles under kind profile, where the home stays
// the exec runner's), and a stall timeout outlasts twice the gateway wait and a poll (ADR-0051
// decision 10).
func agentSiteProblems(cfg config.Config) []error {
	var out []error
	b := cfg.Backends
	type slot struct {
		name string
		be   config.Backend
	}
	slots := []slot{{"local", b.Local}, {"local_fallback", b.LocalFallback}, {"cloud", b.Cloud}}
	for i, a := range b.Additional {
		slots = append(slots, slot{fmt.Sprintf("additional[%d]", i), a})
	}
	perProfile := cfg.Runner.Kind == config.RunnerKindProfile
	roles := cfg.Runner.Agent.ModelRoles
	named := map[string]bool{}
	for _, s := range slots {
		if s.be.Home == "" { // not dispatched to
			continue
		}
		if !perProfile {
			if role := s.be.Home; !modelRole.MatchString(role) {
				out = append(out, fmt.Errorf("backends %s: home %q: under runner.kind agent a backend's home is the model role its sessions ask the gateway for (a slug)", s.name, role))
			}
			continue
		}
		named[s.be.Name] = true
		switch role, ok := roles[s.be.Name]; {
		case !ok:
			out = append(out, fmt.Errorf("backends %s: runner.agent.model_roles has no entry for backend %q: under runner.kind profile an agent session asks the gateway for the role named there (the backend's home stays the exec runner's)", s.name, s.be.Name))
		case !modelRole.MatchString(role):
			out = append(out, fmt.Errorf("runner.agent.model_roles: backend %q: %q is not a model role (a slug)", s.be.Name, role))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(roles)) {
		if perProfile && !named[name] {
			out = append(out, fmt.Errorf("runner.agent.model_roles names %q, which is no backend that is dispatched to", name))
		}
	}
	wait := time.Duration(cfg.Runner.Agent.GatewayWaitSeconds * float64(time.Second))
	stall := time.Duration(cfg.Runner.StallTimeoutSeconds) * time.Second
	if minimum := agentrunner.MinStallTimeout(wait); stall > 0 && stall < minimum {
		out = append(out, fmt.Errorf("runner.stall_timeout_seconds %d is under %.2f: a stall must outlast twice the gateway wait and a poll, so records that are merely late never stall a run", cfg.Runner.StallTimeoutSeconds, minimum.Seconds()))
	}
	return out
}

var modelRole = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)

// productionProblems are what controller check --production refuses: an unisolated launcher, which
// a production configuration never runs (ADR-0051 decision 9, the overlay's validation).
func productionProblems(cfg config.Config) []error {
	a := cfg.Runner.Agent
	if cfg.Runner.UsesAgent() && (a.Unisolated || a.Launcher == agentrunner.LauncherDevelopment) {
		return []error{errors.New("runner.agent: the development launcher (unisolated: true) runs every session as the controller's own user; a production configuration never runs it")}
	}
	return nil
}

// selectionProblems are runner.kind profile's rules for the loaded profiles (ADR-0051 decision
// 18): every profile has a runner. A profile that runner.profiles names under neither exec nor
// agent, with no default, is a problem (check and serve refuse it, and so does a profile reload),
// so a new profile never lands on a runner nobody chose for it. The notes name each entry of the
// selection that no loaded profile has: it selects nothing, and is most often a profile that was
// removed or misspelt.
func selectionProblems(cfg config.Config, profiles []*profile.Profile) (problems []error, notes []string) {
	if cfg.Runner.Kind != config.RunnerKindProfile {
		return nil, nil
	}
	loaded := map[string]bool{}
	for _, p := range profiles {
		loaded[p.AgentKey] = true
		if _, ok := cfg.Runner.RunnerOf(p.AgentKey); !ok {
			problems = append(problems, fmt.Errorf("profile %s has no runner: under runner.kind profile, runner.profiles names each profile under exec (a module job unit behind the dispatcher) or agent (its own run unit), or sets a default", p.AgentKey))
		}
	}
	sel := cfg.Runner.Profiles
	for _, l := range []struct {
		kind string
		keys []string
	}{{config.RunnerKindExec, sel.Exec}, {config.RunnerKindAgent, sel.Agent}} {
		for _, k := range l.keys {
			if !loaded[k] {
				notes = append(notes, fmt.Sprintf("runner.profiles.%s names %s, which no loaded profile has: it selects nothing", l.kind, k))
			}
		}
	}
	return problems, notes
}

// agentProfiles are the profiles the agent runner runs: all of them under runner.kind agent, the
// selection's under kind profile, none otherwise.
func agentProfiles(cfg config.Config, profiles []*profile.Profile) []*profile.Profile {
	var out []*profile.Profile
	for _, p := range profiles {
		if kind, ok := cfg.Runner.RunnerOf(p.AgentKey); ok && kind == config.RunnerKindAgent {
			out = append(out, p)
		}
	}
	return out
}

// newRunner is the configured runner; nil with no kind. Under runner.kind profile it is the two
// runners behind the selection (package perprofile): the pool still sees one Runner, so the queue
// and the admission count are shared.
func newRunner(cfg config.Config, tokens *runauth.Source) (runner.Runner, error) {
	r := cfg.Runner
	switch r.Kind {
	case "":
		return nil, nil
	case config.RunnerKindAgent:
		return newAgentRunner(cfg, tokens)
	case config.RunnerKindExec:
		return newExecRunner(cfg)
	case config.RunnerKindProfile:
		er, err := newExecRunner(cfg)
		if err != nil {
			return nil, err
		}
		ar, err := newAgentRunner(cfg, tokens)
		if err != nil {
			return nil, err
		}
		return perprofile.New(perprofile.Config{
			Exec: er, Agent: ar, Of: r.RunnerOf,
			ModelRoles: maps.Clone(r.Agent.ModelRoles), CloudRole: r.Agent.ModelRoles[cfg.Backends.Cloud.Name],
		})
	}
	return nil, fmt.Errorf("kind %q is not built in", r.Kind)
}

func newAgentRunner(cfg config.Config, tokens *runauth.Source) (runner.Runner, error) {
	r := cfg.Runner
	a := r.Agent
	classes := map[int]runner.Class{}
	for code, name := range a.ExitClasses {
		c, ok := runner.ParseClass(name)
		if !ok {
			return nil, fmt.Errorf("agent.exit_classes: exit status %d names no runner class", code)
		}
		classes[code] = c
	}
	ac := agentrunner.Config{
		Launcher: a.Launcher, Unisolated: a.Unisolated, Body: a.Body, ExitClasses: classes,
		GatewayURL: a.GatewayURL, GatewayKeyFile: a.GatewayKeyFile, ContractVersion: a.ContractVersion,
		GatewayWait:   time.Duration(a.GatewayWaitSeconds * float64(time.Second)),
		MaxUsageBytes: a.MaxUsageBytes, MaxResponseBytes: a.MaxResponseBytes,
		RunDirBase: r.RunDirBase, EnvAllowlist: r.EnvAllowlist, DenyEnv: secretEnv(cfg),
	}
	if cfg.RunTokens != nil {
		ac.Tokens = tokens
	}
	if a.Launcher == agentrunner.LauncherUnit {
		u := a.Unit.WithDefaults()
		ac.Unit = agentrunner.UnitConfig{InputRoot: u.InputRoot, OutputRoot: u.OutputRoot, ConfigRoot: u.ConfigRoot}
	}
	if a.GatewayUsageKeyFile != "" {
		if !filepath.IsAbs(a.GatewayUsageKeyFile) {
			return nil, errors.New("agent.gateway_usage_key_file must be an absolute path")
		}
		ac.Gateway = agentrunner.NewHTTPGateway(a.GatewayURL, a.GatewayUsageKeyFile)
	}
	return agentrunner.New(ac)
}

func newExecRunner(cfg config.Config) (runner.Runner, error) {
	r := cfg.Runner
	classes := map[int]runner.Class{}
	for code, name := range r.Exec.ExitClasses {
		c, ok := runner.ParseClass(name)
		if !ok {
			return nil, fmt.Errorf("exec.exit_classes: exit status %d names no runner class", code)
		}
		classes[code] = c
	}
	return execrunner.New(execrunner.Config{
		Argv: r.Exec.Argv, UsageArgs: r.Exec.UsageArgs, ToolsetsArgs: r.Exec.ToolsetsArgs,
		ExitClasses: classes, EnvAllowlist: r.EnvAllowlist, DenyEnv: secretEnv(cfg), RunDirBase: r.RunDirBase,
		MaxResponseBytes: r.Exec.MaxResponseBytes, KillGrace: time.Duration(r.Exec.KillGraceSeconds) * time.Second,
	})
}

// promptStats is the store's last-call prompt statistics, for token-weighted admission.
type promptStats interface {
	AgentLastCallPromptP90(agentKey string, limit int) (p90 int, n int, err error)
}

// buildPool is the backend pool the configuration describes, validated. drains and stats are the
// store (nil for a check).
func buildPool(cfg config.Config, r runner.Runner, drains backends.DrainStore, stats promptStats) (*backends.Policy, error) {
	local, cloud := backends.FromConfig(cfg.Backends)
	load, kv := backends.MetricsFromConfig(cfg.EngineMetrics)
	p := &backends.Policy{
		Runner:                 r,
		Backends:               local,
		CloudHome:              cloud,
		InterlockWait:          time.Duration(cfg.InterlockWaitTimeoutSeconds) * time.Second,
		Limits:                 backends.LimitsFromConfig(cfg.Runner),
		JobLimit:               backends.JobLimitFromConfig(cfg.Runner),
		PrimaryFirst:           cfg.PrimaryFirst,
		LoadMetrics:            load,
		KV:                     kv,
		TokenWeightedAdmission: cfg.TokenWeightedAdmission,
		KVBudgetFraction:       cfg.KVBudgetFraction,
		DrainStore:             drains,
	}
	if cfg.LockPath != "" {
		p.Interlock = inference.NewInterlock(cfg.LockPath, 0)
	}
	if stats != nil {
		p.AgentPromptP90 = func(agent string) (int, int) {
			p90, n, err := stats.AgentLastCallPromptP90(agent, 200)
			if err != nil {
				return 0, 0
			}
			return p90, n
		}
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// isUnreadable reports whether a problem is a file that cannot be read at all.
func isUnreadable(err error) bool {
	return errors.Is(err, errUnreadable) || errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission)
}
