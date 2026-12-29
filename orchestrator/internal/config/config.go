// SPDX-License-Identifier: Apache-2.0

// Package config loads the controller's configuration: one YAML file, decoded strictly (an
// unknown key at any level is refused), with keys that name no product. A configuration written
// for the private controller this one replaces loads too, its old keys mapped to the new ones
// (Load notes each), until Migrate rewrites it; one that sets both an old key and its new key is
// refused, and so is one that sets a key of what was not ported (the HTTP passthrough). The table
// of old and new keys is docs/orchestration-controller.md, "The controller's configuration".
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/homelab-next/homelab-next/orchestrator/internal/gatewaytag"
	"github.com/homelab-next/homelab-next/orchestrator/internal/pathscope"
	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
)

// Backend is one inference backend of the pool. The controller never calls a backend's API
// itself: a runner session does, through the gateway its home configures. What the controller
// keeps of a backend is its name, how much it may carry and how to probe it.
type Backend struct {
	Name string `yaml:"name"`
	// Home is the runner's configuration reference for sessions on this backend (opaque to the
	// controller: the runner reads it). A backend without one is not dispatched to.
	Home string `yaml:"home"`
	// Endpoint is host:port of the backend's model server, which the runner's progress liveness
	// watches for socket traffic. A probe only: nothing is sent to it.
	Endpoint string `yaml:"endpoint"`
	// Weight is the backend's relative capacity for weighted selection; 0 or less counts as 1.
	Weight int `yaml:"weight"`
	// Tags are capability labels a profile's backend_affinity.require_tags matches. Declarative:
	// nothing checks them against the model the backend serves.
	Tags []string `yaml:"tags"`
	// MaxContext is the backend's usable context window in tokens; 0 is unknown, and a profile's
	// min_context never matches an unknown window.
	MaxContext int `yaml:"max_context"`
	// MaxConcurrent is the backend's measured concurrent-request ceiling; 0 is unmeasured (never
	// penalised by load-based selection).
	MaxConcurrent int `yaml:"max_concurrent"`
	// LoadProbeURLs are metrics endpoints read for the backend's running and waiting requests;
	// empty: the controller's own in-flight count. Probes only.
	LoadProbeURLs []string `yaml:"load_probe_urls"`
	// HealthURL is probed with GET; a non-2xx or unreachable answer marks the backend down. Empty:
	// never marked down. A probe only.
	HealthURL string `yaml:"health_url"`
	// NeedsInterlock: calls to this backend serialise through the shared lock file (lock_path).
	// Unset is true; use InterlockRequired.
	NeedsInterlock *bool `yaml:"needs_interlock"`
}

// InterlockRequired resolves NeedsInterlock's default: unset means true.
func (b Backend) InterlockRequired() bool { return b.NeedsInterlock == nil || *b.NeedsInterlock }

// Backends is the pool: a local backend, an optional second local one tried after it, further
// local backends, and the cloud backend a job that is not local-only falls back to.
type Backends struct {
	Local         Backend   `yaml:"local"`
	LocalFallback Backend   `yaml:"local_fallback"`
	Cloud         Backend   `yaml:"cloud"`
	Additional    []Backend `yaml:"additional"`
}

// Runner selects the runner and holds the limits the controller puts on every runner session.
type Runner struct {
	// Kind is the runner sessions run on: "agent" (the agent-runner contract, ADR-0051: a
	// provider's runner body behind a launcher, configured by Agent), "exec" (a generic
	// subprocess, configured by Exec) or "profile" (the runner is chosen per profile, Profiles
	// naming which of the two runs each; ADR-0051 decision 18). Empty: no runner, which loads (a
	// migrated configuration has none) but cannot serve.
	Kind string `yaml:"kind"`
	// Profiles names each profile's runner (kind: profile); set only with that kind.
	Profiles RunnerProfiles `yaml:"profiles"`
	// Exec configures the exec runner (kind: exec or profile); set only with those kinds.
	Exec ExecRunner `yaml:"exec"`
	// Agent configures the agent runner (kind: agent or profile); set only with those kinds.
	Agent AgentRunner `yaml:"agent"`
	// TimeoutSeconds bounds one attempt.
	TimeoutSeconds int `yaml:"timeout_seconds"`
	// JobTimeoutSeconds bounds one job's whole attempt chain (every backend tried, the cloud
	// fallback included); 0 is twice TimeoutSeconds.
	JobTimeoutSeconds int `yaml:"job_timeout_seconds"`
	// StallTimeoutSeconds ends a session that shows no progress for this long; 0 disables it.
	StallTimeoutSeconds int `yaml:"stall_timeout_seconds"`
	// StallPollIntervalSeconds is how often progress is sampled; 0 is the runner's default.
	StallPollIntervalSeconds int `yaml:"stall_poll_interval_seconds"`
	// Liveness is what counts as progress: "" or "cpu" (CPU time of the session's process tree),
	// or "progress" (socket traffic to the backend's endpoint, or the backend's token progress).
	Liveness string `yaml:"liveness"`
	// MaxTurns caps the model turns of one session; 0 is no cap.
	MaxTurns int `yaml:"max_turns"`
	// RunDirBase: each session gets a fresh owner-only working directory under it, removed when
	// the session ends. Empty: the system's temporary directory.
	RunDirBase string `yaml:"run_dir_base"`
	// EnvAllowlist: a session gets only these of the controller's environment variables (an exact
	// name, or a prefix ending in "*"). Empty: none. events.token_env is never passed, whatever
	// the list says, and an entry that covers it is refused by the controller's check.
	EnvAllowlist []string `yaml:"env_allowlist"`
	// JobHomeRoot is where a runner keeps per-job homes; empty is beside db_path.
	JobHomeRoot string `yaml:"job_home_root"`
}

// The built-in runner kinds.
const (
	RunnerKindExec  = "exec"
	RunnerKindAgent = "agent"
	// RunnerKindProfile: one controller, one queue and one admission count, the runner chosen per
	// profile (Runner.Profiles) between the exec runner and the agent runner.
	RunnerKindProfile = "profile"
)

// RunnerProfiles is the per-profile runner selection (runner.kind: profile): which runner runs
// each profile, by agent key. A profile is named by one list at most. One named by neither runs on
// Default when that is set; with no Default it has no runner, which the controller's check, its
// start and a profile reload refuse (a new profile never lands on a runner nobody chose for it).
type RunnerProfiles struct {
	// Exec are the profiles the exec runner runs (runner.exec): a site's module job units behind
	// its dispatcher command.
	Exec []string `yaml:"exec"`
	// Agent are the profiles the agent runner runs (runner.agent), each in its own run unit under
	// the unit launcher. `controller agent-units` renders a template, a grants file and the polkit
	// rule's name for these profiles only.
	Agent []string `yaml:"agent"`
	// Default is the runner of a profile neither list names: "exec", "agent", or "" (none: such a
	// profile is refused).
	Default string `yaml:"default"`
}

// IsZero reports whether p sets nothing.
func (p RunnerProfiles) IsZero() bool {
	return len(p.Exec) == 0 && len(p.Agent) == 0 && p.Default == ""
}

// UsesExec reports whether the configuration runs any session on the exec runner.
func (r Runner) UsesExec() bool { return r.Kind == RunnerKindExec || r.Kind == RunnerKindProfile }

// UsesAgent reports whether the configuration runs any session on the agent runner.
func (r Runner) UsesAgent() bool { return r.Kind == RunnerKindAgent || r.Kind == RunnerKindProfile }

// RunnerOf is the runner kind (RunnerKindExec or RunnerKindAgent) that runs the profile agentKey,
// and whether it has one: under kind exec or agent every profile has that one; under kind profile
// the list that names it, else Profiles.Default.
func (r Runner) RunnerOf(agentKey string) (string, bool) {
	switch r.Kind {
	case RunnerKindExec, RunnerKindAgent:
		return r.Kind, true
	case RunnerKindProfile:
		if slices.Contains(r.Profiles.Exec, agentKey) {
			return RunnerKindExec, true
		}
		if slices.Contains(r.Profiles.Agent, agentKey) {
			return RunnerKindAgent, true
		}
		if r.Profiles.Default != "" {
			return r.Profiles.Default, true
		}
	}
	return "", false
}

// AgentRunner configures the agent runner (package runner/agent, ADR-0051). Under it a backend's
// home is the model role its sessions ask the gateway for (a slug).
type AgentRunner struct {
	// Launcher starts each session's body: "development" (the body as the controller's own user,
	// for CI and the lab-in-a-box; ADR-0051 decision 9) or "unit" (each session in its own systemd
	// unit as its profile's user; decisions 7 and 8).
	Launcher string `yaml:"launcher"`
	// Unisolated must be true with the development launcher, which isolates nothing: controller
	// check refuses that launcher without it, serve refuses it beyond loopback or on a host with
	// agent units or users, and controller check --production refuses it outright.
	Unisolated bool `yaml:"unisolated"`
	// Body is the provider's runner body (its manifest's): an absolute program and arguments.
	Body []string `yaml:"body"`
	// ContractVersion is the agent-runner contract version the provider's manifest claims ("1.0",
	// the default, or "1.1"): under 1.1 a session with a run pack is given the pack (ADR-0068).
	ContractVersion string `yaml:"contract_version"`
	// ExitClasses names the class of a body's exit status (backend-fault, concurrency-limited or
	// turn-failed); an unmapped status is internal.
	ExitClasses map[int]string `yaml:"exit_classes"`
	// GatewayURL is the gateway every session's model calls go to ($HNX_GATEWAY_URL), never an
	// engine.
	GatewayURL string `yaml:"gateway_url"`
	// GatewayKeyFile holds the key sessions present to the gateway (the development launcher's;
	// the unit launcher loads each profile's sealed key).
	GatewayKeyFile string `yaml:"gateway_key_file"`
	// GatewayUsageKeyFile holds the gateway's telemetry reader key: with it the runner reads the
	// gateway's records to corroborate a session's claims and its progress. Unset: nothing is
	// corroborated (such a claim is internal) and progress liveness never stalls a session.
	GatewayUsageKeyFile string `yaml:"gateway_usage_key_file"`
	// GatewayWaitSeconds bounds the wait for the gateway's records (0: 2 seconds).
	GatewayWaitSeconds float64 `yaml:"gateway_wait_seconds"`
	// MaxUsageBytes bounds a session's usage stream and MaxResponseBytes its answer (0: 1 MiB).
	MaxUsageBytes    int64 `yaml:"max_usage_bytes"`
	MaxResponseBytes int64 `yaml:"max_response_bytes"`
	// Unit configures the unit launcher (launcher: unit) and what `controller agent-units`
	// renders for it; set only with that launcher.
	Unit AgentUnit `yaml:"unit"`
	// ModelRoles gives, per backend name, the model role an agent session on that backend asks the
	// gateway for (a slug). Under runner.kind profile only, where a backend's home stays the exec
	// runner's reference: every backend that is dispatched to needs one. Under kind agent a
	// backend's home is the role, and this is refused.
	ModelRoles map[string]string `yaml:"model_roles"`
}

// AgentUnit is the unit launcher's layout and each run unit's limits (ADR-0051 decisions 7 and
// 8). Every field has a default.
type AgentUnit struct {
	// ControllerUser is the controller's system user, the polkit rule's one subject (default
	// orchestrator).
	ControllerUser string `yaml:"controller_user"`
	// InputRoot holds each run's inputs (default /var/lib/orchestrator/runs), OutputRoot each
	// profile's output root (default /var/lib/hnx-agent), ConfigRoot each profile's grants file
	// (default /etc/hnx-agent) and CredStore each profile's sealed gateway key (default
	// /etc/credstore.encrypted).
	InputRoot  string `yaml:"input_root"`
	OutputRoot string `yaml:"output_root"`
	ConfigRoot string `yaml:"config_root"`
	CredStore  string `yaml:"credstore"`
	// MemoryMax (default 4G), TasksMax (default 512) and CPUQuota (default 200%) bound each run's
	// unit; an OOM kill under MemoryMax is resource-limit.
	MemoryMax string `yaml:"memory_max"`
	TasksMax  int    `yaml:"tasks_max"`
	CPUQuota  string `yaml:"cpu_quota"`
	// ResolverAddresses are allowed besides the gateway when the runner body resolves names itself.
	ResolverAddresses []string `yaml:"resolver_addresses"`
	// ActivityToken makes every run unit load the sealed credential "activity-token" beside the
	// profile's gateway key (<credstore>/hnx-agent-<profile>.activity-token), which the runner
	// body reads to report the run's live state to the status hub. Reporting stays off in a run
	// whose body is given no --activity-url. The hub's address is allowed through
	// resolver_addresses.
	ActivityToken bool `yaml:"activity_token"`
}

// IsZero reports whether a sets nothing.
func (a AgentRunner) IsZero() bool {
	return a.Launcher == "" && !a.Unisolated && len(a.Body) == 0 && len(a.ExitClasses) == 0 && a.GatewayURL == "" &&
		a.GatewayKeyFile == "" && a.GatewayUsageKeyFile == "" && a.GatewayWaitSeconds == 0 && a.MaxUsageBytes == 0 &&
		a.MaxResponseBytes == 0 && a.Unit.IsZero() && len(a.ModelRoles) == 0 && a.ContractVersion == ""
}

// IsZero reports whether u sets nothing.
func (u AgentUnit) IsZero() bool {
	return u.ControllerUser == "" && u.InputRoot == "" && u.OutputRoot == "" && u.ConfigRoot == "" && u.CredStore == "" &&
		u.MemoryMax == "" && u.TasksMax == 0 && u.CPUQuota == "" && len(u.ResolverAddresses) == 0 && !u.ActivityToken
}

// WithDefaults is u with every unset field at its default.
func (u AgentUnit) WithDefaults() AgentUnit {
	def := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	def(&u.ControllerUser, "orchestrator")
	def(&u.InputRoot, "/var/lib/orchestrator/runs")
	def(&u.OutputRoot, "/var/lib/hnx-agent")
	def(&u.ConfigRoot, "/etc/hnx-agent")
	def(&u.CredStore, "/etc/credstore.encrypted")
	def(&u.MemoryMax, "4G")
	def(&u.CPUQuota, "200%")
	if u.TasksMax == 0 {
		u.TasksMax = 512
	}
	return u
}

// ExecRunner configures the exec runner (package runner/exec): the command each session runs, with
// placeholders such as {prompt}, {usage_path} and {toolsets}, and how its exit statuses are classed.
type ExecRunner struct {
	Argv         []string `yaml:"argv"`
	UsageArgs    []string `yaml:"usage_args"`
	ToolsetsArgs []string `yaml:"toolsets_args"`
	// ExitClasses names the runner class of a non-zero exit status (a class's name, such as
	// concurrency-limited); an unlisted status is turn-failed.
	ExitClasses map[int]string `yaml:"exit_classes"`
	// MaxResponseBytes bounds a session's answer; 0 is the runner's default (1 MiB).
	MaxResponseBytes int64 `yaml:"max_response_bytes"`
	// KillGraceSeconds is the time a cancelled session's process group has between SIGTERM and
	// SIGKILL; 0 is the runner's default (5).
	KillGraceSeconds int `yaml:"kill_grace_seconds"`
}

// IsZero reports whether e sets nothing.
func (e ExecRunner) IsZero() bool {
	return len(e.Argv) == 0 && len(e.UsageArgs) == 0 && len(e.ToolsetsArgs) == 0 && len(e.ExitClasses) == 0 &&
		e.MaxResponseBytes == 0 && e.KillGraceSeconds == 0
}

// The values of findings_check.
const (
	FindingsEnforce = "enforce"
	FindingsRecord  = "record"
)

// livenessModes are runner.liveness's values.
var livenessModes = map[string]bool{"": true, "cpu": true, "progress": true}

// Events configures the job lifecycle event sender (package events).
type Events struct {
	// ForwarderURL receives each CloudEvents envelope as a POST (the forwarder contract). Empty
	// disables events.
	ForwarderURL string `yaml:"forwarder_url"`
	// Source is the envelope source, a svc: logical id. Empty: events.DefaultSource.
	Source string `yaml:"source"`
	// TokenEnv names an environment variable holding a bearer token for the forwarder.
	TokenEnv string `yaml:"token_env"`
	// TokenFile names a file holding the forwarder's bearer token (one line), read once at start.
	// Prefer it to TokenEnv: an environment variable is visible to every process of the same user
	// through /proc, a file under a systemd credential directory is not in the environment at all.
	// Setting both is refused.
	TokenFile string `yaml:"token_file"`
	// QueueSize bounds the durable outbox (undelivered events); 0 is the sender's default.
	QueueSize int `yaml:"queue_size"`
	// GatewayTagPrefix prefixes the run id in the gateway tag every model request of a job
	// carries. Empty: the bare run id.
	GatewayTagPrefix string `yaml:"gateway_tag_prefix"`
}

// APIAuth configures bearer-token authentication of the HTTP API. It is on unless the file says
// enabled: false (Enabled nil is on: a safe default never rests on a key someone forgot).
type APIAuth struct {
	// Enabled: nil or true turns auth on, and TokensFile must then load or the controller refuses
	// to start; false serves the API with no token, on a loopback address only (package api).
	Enabled *bool `yaml:"enabled"`
	// TokensFile lists {caller, sha256, scopes}: each caller's token digest, never the token.
	TokensFile string `yaml:"tokens_file"`
}

// RunTokens is one set of run token keys per verifier; no key serves both.
type RunTokens struct {
	Gateway *TokenKeys `yaml:"gateway"`
	Broker  *TokenKeys `yaml:"broker"`
}

// TokenKeys are a verifier's keys by kid, at most two (a rotation's overlap), of which
// SigningKid signs. Each is read once at start.
type TokenKeys struct {
	SigningKid string               `yaml:"signing_kid"`
	Keys       map[string]SecretRef `yaml:"keys"`
}

// SecretRef names where a secret is: an environment variable or a file, never the value.
type SecretRef struct {
	Env  string `yaml:"env"`
	File string `yaml:"file"`
}

// DefaultRunUsageInterval is how often the backstop reads running runs' spend.
const DefaultRunUsageInterval = 30

// RunUsage is the gateway whose usage records the controller reads with the telemetry reader's
// key, and how often the backstop reads them.
type RunUsage struct {
	GatewayURL      string    `yaml:"gateway_url"`
	Key             SecretRef `yaml:"key"`
	IntervalSeconds int       `yaml:"interval_seconds"`
}

// SecretRefs are the references of every secret the run blocks name.
func (c Config) SecretRefs() []SecretRef {
	var out []SecretRef
	if t := c.RunTokens; t != nil {
		for _, k := range []*TokenKeys{t.Gateway, t.Broker} {
			if k == nil {
				continue
			}
			for _, kid := range slices.Sorted(maps.Keys(k.Keys)) {
				out = append(out, k.Keys[kid])
			}
		}
	}
	if c.RunUsage != nil {
		out = append(out, c.RunUsage.Key)
	}
	return out
}

// check accepts an absent set.
func (k *TokenKeys) check(at string) error {
	if k == nil {
		return nil
	}
	if len(k.Keys) < 1 || len(k.Keys) > 2 {
		return fmt.Errorf("%s.keys: one key, or two during a rotation", at)
	}
	for _, kid := range slices.Sorted(maps.Keys(k.Keys)) {
		if !kidRe.MatchString(kid) {
			return fmt.Errorf("%s.keys: kid %q", at, kid)
		}
		if err := k.Keys[kid].check(at + ".keys." + kid); err != nil {
			return err
		}
	}
	if _, ok := k.Keys[k.SigningKid]; !ok {
		return fmt.Errorf("%s.signing_kid %q names none of its keys", at, k.SigningKid)
	}
	return nil
}

func (r SecretRef) check(at string) error {
	if (r.Env == "") == (r.File == "") {
		return fmt.Errorf("%s: name exactly one of env and file", at)
	}
	if r.File != "" && (!filepath.IsAbs(r.File) || filepath.Clean(r.File) != r.File) {
		return fmt.Errorf("%s.file %q: want a clean absolute path", at, r.File)
	}
	return nil
}

func (c Config) checkRunBlocks() error {
	if t := c.RunTokens; t != nil {
		if t.Gateway == nil && t.Broker == nil {
			return errors.New("run_tokens names no verifier (gateway, broker)")
		}
		if err := t.Gateway.check("run_tokens.gateway"); err != nil {
			return err
		}
		if err := t.Broker.check("run_tokens.broker"); err != nil {
			return err
		}
		if t.Gateway != nil && t.Broker != nil {
			for _, g := range t.Gateway.Keys {
				for kid, b := range t.Broker.Keys {
					if g == b {
						return fmt.Errorf("run_tokens.broker.keys.%s: names a gateway key; each verifier has its own", kid)
					}
				}
			}
		}
	}
	if u := c.RunUsage; u != nil {
		parsed, err := url.Parse(u.GatewayURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil ||
			parsed.RawQuery != "" || parsed.Fragment != "" {
			return errors.New("run_usage.gateway_url: want http(s)://host[:port][/path], without credentials")
		}
		if u.IntervalSeconds < 0 {
			return errors.New("run_usage.interval_seconds is negative")
		}
		return u.Key.check("run_usage.key")
	}
	return nil
}

var kidRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// scopeKeys are the keys a scope block must set, each present even when empty, so a missing key
// is never read as "nothing denied" or "no findings root".
var scopeKeys = []string{"denied_roots", "findings_root", "shared_write", "reserved_names"}

// Recall is where the controller reads the active recalls (package recall).
type Recall struct {
	// BrokerSocket is the broker's Unix socket. The broker knows the controller by its uid: its
	// manifest lists that uid as a caller whose profile may recall.status and nothing else.
	BrokerSocket string `yaml:"broker_socket"`
	// TickSeconds is how often it is asked; 0 is DefaultRecallTick, at most 60.
	TickSeconds int `yaml:"tick_seconds"`
}

// DefaultRecallTick is Recall.TickSeconds when it is not set.
const DefaultRecallTick = 10

// Config is the controller's configuration.
type Config struct {
	DBPath   string `yaml:"db_path"`
	HTTPAddr string `yaml:"http_addr"`
	LockPath string `yaml:"lock_path"`
	// FleetStopFile is the fleet stop's local switch (ADR-0047 decision 11): while anything is at
	// this path, or its directory is missing, the fleet is stopped. Empty: the stop flag only.
	FleetStopFile string `yaml:"fleet_stop_file"`
	// Recall turns on the controller's part of an incident recall (ADR-0047 decision 12);
	// absent = off.
	Recall   *Recall  `yaml:"recall"`
	Backends Backends `yaml:"backends"`
	Runner   Runner   `yaml:"runner"`
	// InterlockWaitTimeoutSeconds bounds how long a NeedsInterlock call waits for the lock before
	// it falls over to the next backend; 0 waits without bound.
	InterlockWaitTimeoutSeconds int `yaml:"interlock_wait_timeout_seconds"`
	// GrantsCatalog is the MCP server catalog of kinds (package grants; `hnx mcp catalog render
	// --client orchestrator`). Empty: no profile may declare grants.
	GrantsCatalog string `yaml:"grants_catalog"`
	// TokenWeightedAdmission admits queued jobs against a KV-token budget as well as the slot
	// cap. Off by default.
	TokenWeightedAdmission bool `yaml:"token_weighted_admission"`
	// KVBudgetFraction of the KV pool reservations may fill; 0 is 0.8.
	KVBudgetFraction float64 `yaml:"kv_budget_fraction"`
	// PrimaryFirst tries backends in configured order instead of weighted round-robin.
	PrimaryFirst bool `yaml:"primary_first"`
	// EngineMetrics names the metrics load_probe_urls serve (no default: the engine's own names,
	// which a site writes).
	EngineMetrics EngineMetrics `yaml:"engine_metrics"`
	// Concurrency caps the jobs running at once, over every backend; 0 is 1.
	Concurrency int `yaml:"concurrency"`
	// OrphanGraceSeconds: how long a job may have no live executor before the orphan sweep ends
	// it; 0 is 600, negative disables the sweep.
	OrphanGraceSeconds int `yaml:"orphan_grace_seconds"`
	// BackendHealthIntervalSeconds: how often health_url is probed; 0 is 15.
	BackendHealthIntervalSeconds int `yaml:"backend_health_interval_seconds"`
	// ProfilesDir is the profiles' directory (required).
	ProfilesDir string `yaml:"profiles_dir"`
	// ProfileExtensions are the deployment's own top-level profile keys; each needs an entry in
	// ProfileExtensionSchemas: a schema (inline, or the path of a JSON or YAML file relative to
	// the config's directory) or the string "opaque" to carry it unchecked.
	ProfileExtensions       []string             `yaml:"profile_extensions"`
	ProfileExtensionSchemas map[string]yaml.Node `yaml:"profile_extension_schemas"`
	// CursorFileTemplate is the one path shape a profile's prompt_context.cursor_file may take;
	// only profile.DefaultCursorTemplate is accepted for now.
	CursorFileTemplate string `yaml:"cursor_file_template"`
	// PromptDir is the one directory profiles' prompt text files are read from; relative to the
	// config's directory when not absolute. Empty: profiles may name no such file.
	PromptDir string `yaml:"prompt_dir"`
	// PromptStateFiles are the absolute state files a profile's prompt_context may name.
	PromptStateFiles []string `yaml:"prompt_state_files"`
	// FactsCommands is the catalog of facts commands, by name (profile.FactsCommand).
	FactsCommands map[string]profile.FactsCommand `yaml:"facts_commands"`
	// TreeRoot is the shared tree's root; when set, a job that ends cleanly but wrote nothing
	// under its profile's findings prefix is marked failed. Empty disables the check.
	TreeRoot string `yaml:"tree_root"`
	// FindingsCheck is what the findings check does with a job that wrote nothing: "enforce" (the
	// default, also when empty) fails it, "record" logs that it would have and changes nothing.
	FindingsCheck string `yaml:"findings_check"`
	// AcceptanceDir holds the per-profile acceptance contracts, one <agent_key>.yml each (package
	// accept); relative to the config's directory when not absolute. Empty: no profile has one and
	// no run is verified. A contract in shadow mode records and publishes its verdict and changes
	// no job; one in enforce mode fails a rejected job with the failure class rejected.
	AcceptanceDir string `yaml:"acceptance_dir"`
	// BackendStatusCommand is run (argv, no shell) for GET /admin/backend-status, its stdout
	// returned as is. Empty: the route answers 501.
	BackendStatusCommand []string `yaml:"backend_status_command"`
	// LessonsPath and RunbooksPath are the lessons and runbooks registers (record directories,
	// package lessons). lessons_path is required unless lessons_disabled; runbooks_path needs it.
	LessonsPath     string `yaml:"lessons_path"`
	RunbooksPath    string `yaml:"runbooks_path"`
	LessonsDisabled bool   `yaml:"lessons_disabled"`
	// LessonsUnfixedStatuses, when set, limits the lessons a prompt can carry to those whose status
	// is listed (the lab sets [open, partial]: a lesson not yet fixed). Unset: every active lesson.
	LessonsUnfixedStatuses []string `yaml:"lessons_unfixed_statuses"`
	// RunbooksFull is how many of the best matched runbooks a prompt renders in full, as numbered
	// steps with their verify lines; the others keep title and summary. Unset: DefaultRunbooksFull;
	// 0: none.
	RunbooksFull *int `yaml:"runbooks_full"`
	// ProfileSystemsFile is the sidecar mapping each agent key to the canonical systems it works
	// on (`profiles:`): a lesson or runbook sharing a system with the job's profile scores a bonus
	// in the matcher. Relative to the config's directory. Unset: no bonus.
	ProfileSystemsFile string `yaml:"profile_systems_file"`
	// KeyringDir holds the generated key-ring files (<agent_key>.<lane>.yaml); a prompt carries
	// the human_text of its agent's file as a [key-ring] block. Relative to the config's
	// directory. Unset: no block. A missing file leaves one prompt's block out and logs a notice.
	KeyringDir string `yaml:"keyring_dir"`
	// MemoryIndexDir holds the memory index files `hnx agent memory index render` writes
	// (ADR-0050 decision 6): a profile with prompt_context.memory_index gets its file as the
	// [memory-index] block. Relative to the config's directory. Unset: no index. The directory,
	// the file and every directory above it must be owned by root or MemoryIndexUID and be
	// writable by no group or other, else the block is left out and a notice logged.
	MemoryIndexDir string `yaml:"memory_index_dir"`
	// MemoryIndexUID is the uid of the platform's memory user. Unset (0): root alone.
	MemoryIndexUID int `yaml:"memory_index_uid"`
	// RunPack has the pack of a run built by a helper for every profile with
	// prompt_context.run_pack (ADR-0068). Unset: no pack is built, whatever a profile says.
	RunPack *RunPack `yaml:"run_pack"`
	// ReferenceFactsFile holds short facts, each tagged with the systems it is about (package
	// lessons, LoadFacts): a prompt carries a few that share a system with the job's profile
	// (profile_systems_file, required with it), one for each of its systems first, then the best
	// matches to its task, as quoted data. Relative to the config's directory. Unset: none. Read for
	// each prompt; a missing or invalid file leaves one prompt's block out, and the run's record
	// says so.
	ReferenceFactsFile string `yaml:"reference_facts_file"`
	// ReferenceFactsAgents limits the facts to these agent keys' runs. Unset: every profile that
	// has systems.
	ReferenceFactsAgents []string `yaml:"reference_facts_agents"`
	// ReferenceFactsMax and ReferenceFactsMaxChars bound one prompt's facts. Unset:
	// DefaultReferenceFactsMax and DefaultReferenceFactsMaxChars.
	ReferenceFactsMax      int `yaml:"reference_facts_max"`
	ReferenceFactsMaxChars int `yaml:"reference_facts_max_chars"`
	// PromptContracts replace the built-in contracts every dispatch prompt carries (package
	// prompt's DefaultContracts) with these files' texts, in order. Unset: the built-in ones.
	// An explicit empty list is none: the site's opt-out, for a runner with no output tool to name
	// (a conformance stand-in, say). PromptContractsAppend adds files after them (the built-in
	// ones or the replacement).
	PromptContracts       []string `yaml:"prompt_contracts"`
	PromptContractsAppend []string `yaml:"prompt_contracts_append"`
	APIAuth               APIAuth  `yaml:"api_auth"`
	// RunTokens are the keys the controller signs run tokens with (ADR-0047 decision 5); unset:
	// no token is minted.
	RunTokens *RunTokens `yaml:"run_tokens"`
	// RunUsage is the controller's read of the gateway's usage records by trace (decision 8):
	// the backstop, and the confirmation of a budget refusal. Unset: neither.
	RunUsage *RunUsage `yaml:"run_usage"`
	// APIPprof serves the profiling routes (/debug/pprof/*) behind the admin scope; the API
	// refuses it with authentication off.
	APIPprof bool `yaml:"api_pprof"`
	// APIMaxUnfinishedPerCaller bounds one submitter's unfinished jobs (a submit past it is a
	// 429); 0 is the API's default (1000).
	APIMaxUnfinishedPerCaller int    `yaml:"api_max_unfinished_per_caller"`
	Events                    Events `yaml:"events"`
	// Scope is the shared tree's zones (pathscope.Zones). Required, every key present.
	Scope pathscope.Zones `yaml:"scope"`

	// Notices are what loading noted: each old key read under its new name.
	Notices []string `yaml:"-"`

	zones pathscope.Zones // Scope, validated
}

// On reports whether the API authenticates: unless enabled is set false.
func (a APIAuth) On() bool { return a.Enabled == nil || *a.Enabled }

// Zones are the validated scope zones.
func (c Config) Zones() pathscope.Zones { return c.zones }

// Load reads and checks the configuration at path (Parse).
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return Config{}, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes a configuration strictly and checks it. Old keys are read under their new names
// (each noted in Notices); a key set under both names, a key of what was not ported or a repeated
// key is refused.
func Parse(data []byte) (Config, error) { return ParseWith(data, ParseOptions{}) }

// ParseOptions tune ParseWith.
type ParseOptions struct {
	// ExtraRenames are the site's own old key names (SiteRenames), read under their new names and
	// noted as Renames are.
	ExtraRenames SiteRenames
}

// ParseWith is Parse with a site's own renames.
func ParseWith(data []byte, opts ParseOptions) (Config, error) {
	extra, err := opts.ExtraRenames.renames()
	if err != nil {
		return Config{}, err
	}
	doc, err := parseNode(data)
	if err != nil {
		return Config{}, err
	}
	notes, _, err := migrateNode(doc, false, extra)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	raw, err := yaml.Marshal(doc)
	if err != nil {
		return Config{}, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("parse: %w", err)
	}
	cfg.Notices = notes
	if auth := lookup(doc.Content[0], "api_auth"); auth != nil && auth.Kind == yaml.ScalarNode && auth.Tag == "!!null" {
		return Config{}, errors.New("api_auth: null: give the block (tokens_file, or enabled: false), or leave it out")
	}
	if !cfg.APIAuth.On() {
		cfg.Notices = append(cfg.Notices, "api_auth.enabled is false: the API serves every route without a token, on a loopback address only")
	}
	if err := checkScopePresent(doc); err != nil {
		return Config{}, err
	}
	if cfg.zones, err = pathscope.NewZones(cfg.Scope); err != nil {
		return Config{}, fmt.Errorf("scope: %w", err)
	}
	cfg.Scope = cfg.zones
	if err := cfg.check(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// parseNode parses data into one mapping document, refusing a repeated key anywhere (a reader
// would see one of the two values, a migration the other).
func parseNode(data []byte) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	if doc.Kind == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("parse: the configuration must be one mapping")
	}
	if err := noRepeatedKeys(doc.Content[0], ""); err != nil {
		return nil, err
	}
	if err := noAliases(doc.Content[0]); err != nil {
		return nil, err
	}
	return &doc, nil
}

func noRepeatedKeys(n *yaml.Node, at string) error {
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			if seen[k] {
				return fmt.Errorf("parse: %s%s appears twice", at, k)
			}
			seen[k] = true
		}
	}
	for i, c := range n.Content {
		next := at
		if n.Kind == yaml.MappingNode && i%2 == 1 {
			next = at + n.Content[i-1].Value + "."
		}
		if err := noRepeatedKeys(c, next); err != nil {
			return err
		}
	}
	return nil
}

// noAliases refuses anchors, aliases and merge keys: a migration moves keys by name, and one
// reached through an alias would be moved in one place and left in the other.
func noAliases(n *yaml.Node) error {
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return fmt.Errorf("parse: YAML anchors and aliases are not allowed in the configuration")
	}
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if k := n.Content[i]; k.Kind != yaml.ScalarNode || k.ShortTag() == "!!merge" || k.Value == "<<" {
				return fmt.Errorf("parse: a configuration key must be a plain scalar (no merge key)")
			}
		}
	}
	for _, c := range n.Content {
		if err := noAliases(c); err != nil {
			return err
		}
	}
	return nil
}

// checkScopePresent refuses a configuration without a scope block or with one that leaves out a
// key: an absent key would read as its empty value, and an empty value there is a decision.
func checkScopePresent(doc *yaml.Node) error {
	scope := lookup(doc.Content[0], "scope")
	if scope == nil || scope.Kind != yaml.MappingNode {
		return fmt.Errorf("scope: required (the shared tree's zones: %s; see pathscope.Zones)", strings.Join(scopeKeys, ", "))
	}
	var missing []string
	for _, k := range scopeKeys {
		if lookup(scope, k) == nil {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("scope: %s must be set (an empty value is written out, never implied)", strings.Join(missing, ", "))
	}
	return nil
}

// check holds the decoded configuration to the rules decoding cannot state.
// DefaultRunbooksFull is the number of matched runbooks rendered in full when runbooks_full is unset.
const DefaultRunbooksFull = 2

// maxRunbooksFull bounds runbooks_full (the matcher returns at most four runbooks anyway).
const maxRunbooksFull = 4

var unfixedStatusRe = regexp.MustCompile(`^[a-z][a-z_-]{0,31}$`)

// RunbooksFullCount is runbooks_full, or DefaultRunbooksFull when unset.
func (c Config) RunbooksFullCount() int {
	if c.RunbooksFull == nil {
		return DefaultRunbooksFull
	}
	return *c.RunbooksFull
}

// checkRegisterPrompt holds lessons_unfixed_statuses, runbooks_full and the paths that go with
// them to their bounds.
func (c Config) checkRegisterPrompt() error {
	if c.RunbooksFull != nil && (*c.RunbooksFull < 0 || *c.RunbooksFull > maxRunbooksFull) {
		return fmt.Errorf("runbooks_full %d: want 0 to %d", *c.RunbooksFull, maxRunbooksFull)
	}
	if c.LessonsUnfixedStatuses != nil && len(c.LessonsUnfixedStatuses) == 0 {
		return errors.New("lessons_unfixed_statuses: an empty list would keep no lesson (leave the key out for every active lesson)")
	}
	seen := map[string]bool{}
	for _, st := range c.LessonsUnfixedStatuses {
		if !unfixedStatusRe.MatchString(st) {
			return fmt.Errorf("lessons_unfixed_statuses: %q is not a lesson status (a lower-case word)", st)
		}
		if seen[st] {
			return fmt.Errorf("lessons_unfixed_statuses: %q is listed twice", st)
		}
		seen[st] = true
	}
	if c.LessonsDisabled && (len(c.LessonsUnfixedStatuses) > 0 || c.ProfileSystemsFile != "") {
		return errors.New("lessons_disabled: true cannot be combined with lessons_unfixed_statuses / profile_systems_file")
	}
	return nil
}

// The bounds of one prompt's reference facts: the defaults, and the most a site may set.
const (
	DefaultReferenceFactsMax      = 12
	DefaultReferenceFactsMaxChars = 2500
	maxReferenceFacts             = 40
	maxReferenceFactsChars        = 10000
)

// ReferenceFactsLimits are reference_facts_max and reference_facts_max_chars, or their defaults.
func (c Config) ReferenceFactsLimits() (facts, chars int) {
	facts, chars = c.ReferenceFactsMax, c.ReferenceFactsMaxChars
	if facts == 0 {
		facts = DefaultReferenceFactsMax
	}
	if chars == 0 {
		chars = DefaultReferenceFactsMaxChars
	}
	return facts, chars
}

// checkReferenceFacts holds the reference_facts_* keys to their bounds.
func (c Config) checkReferenceFacts() error {
	if c.ReferenceFactsFile == "" {
		if len(c.ReferenceFactsAgents) > 0 || c.ReferenceFactsMax != 0 || c.ReferenceFactsMaxChars != 0 {
			return errors.New("reference_facts_agents, reference_facts_max and reference_facts_max_chars need reference_facts_file")
		}
		return nil
	}
	if c.ProfileSystemsFile == "" {
		return errors.New("reference_facts_file needs profile_systems_file: a fact is chosen by the systems it shares with a profile")
	}
	if n := c.ReferenceFactsMax; n < 0 || n > maxReferenceFacts {
		return fmt.Errorf("reference_facts_max %d: want 1 to %d", n, maxReferenceFacts)
	}
	if n := c.ReferenceFactsMaxChars; n < 0 || n > maxReferenceFactsChars {
		return fmt.Errorf("reference_facts_max_chars %d: want 1 to %d", n, maxReferenceFactsChars)
	}
	seen := map[string]bool{}
	for _, a := range c.ReferenceFactsAgents {
		if strings.TrimSpace(a) == "" || seen[a] {
			return fmt.Errorf("reference_facts_agents: %q is empty or listed twice", a)
		}
		seen[a] = true
	}
	return nil
}

func (c Config) check() error {
	if err := c.checkRegisterPrompt(); err != nil {
		return err
	}
	if err := c.checkRunPack(); err != nil {
		return err
	}
	if err := c.checkRunBlocks(); err != nil {
		return err
	}
	if err := c.checkReferenceFacts(); err != nil {
		return err
	}
	if c.MemoryIndexUID < 0 || (c.MemoryIndexUID != 0 && c.MemoryIndexDir == "") {
		return errors.New("memory_index_uid is a uid and needs memory_index_dir")
	}
	if c.APIPprof && !c.APIAuth.On() {
		return errors.New("api_pprof: profiling needs authentication on (it would open the process's profiles to every local user)")
	}
	switch c.FindingsCheck {
	case "", FindingsEnforce, FindingsRecord:
	default:
		return fmt.Errorf("findings_check %q: want enforce or record", c.FindingsCheck)
	}
	if c.APIMaxUnfinishedPerCaller < 0 {
		return fmt.Errorf("api_max_unfinished_per_caller %d is negative", c.APIMaxUnfinishedPerCaller)
	}
	if c.APIAuth.On() && strings.TrimSpace(c.APIAuth.TokensFile) == "" {
		return errors.New("api_auth: authentication is on (the default) and no api_auth.tokens_file is given: name the tokens file, or set api_auth.enabled: false to serve without a token on a loopback address")
	}
	if err := c.Runner.check(); err != nil {
		return err
	}
	if !livenessModes[c.Runner.Liveness] {
		return fmt.Errorf("runner.liveness %q: want cpu or progress", c.Runner.Liveness)
	}
	for _, v := range []struct {
		key string
		n   int
	}{
		{"runner.timeout_seconds", c.Runner.TimeoutSeconds}, {"runner.job_timeout_seconds", c.Runner.JobTimeoutSeconds},
		{"runner.stall_timeout_seconds", c.Runner.StallTimeoutSeconds}, {"runner.stall_poll_interval_seconds", c.Runner.StallPollIntervalSeconds},
		{"runner.max_turns", c.Runner.MaxTurns}, {"interlock_wait_timeout_seconds", c.InterlockWaitTimeoutSeconds},
		{"backend_health_interval_seconds", c.BackendHealthIntervalSeconds}, {"concurrency", c.Concurrency},
	} {
		if v.n < 0 {
			return fmt.Errorf("%s %d is negative", v.key, v.n)
		}
	}
	if err := c.EngineMetrics.Check(); err != nil {
		return err
	}
	if c.KVBudgetFraction < 0 || c.KVBudgetFraction > 1 {
		return fmt.Errorf("kv_budget_fraction %v: want 0 (the default) to 1", c.KVBudgetFraction)
	}
	if c.FleetStopFile != "" && (!filepath.IsAbs(c.FleetStopFile) || filepath.Clean(c.FleetStopFile) != c.FleetStopFile) {
		return fmt.Errorf("fleet_stop_file %q: want a clean absolute path", c.FleetStopFile)
	}
	if r := c.Recall; r != nil {
		if !filepath.IsAbs(r.BrokerSocket) || filepath.Clean(r.BrokerSocket) != r.BrokerSocket {
			return fmt.Errorf("recall.broker_socket %q: want a clean absolute path", r.BrokerSocket)
		}
		if r.TickSeconds < 0 || r.TickSeconds > 60 {
			return fmt.Errorf("recall.tick_seconds %d: want 0 (the default) to 60", r.TickSeconds)
		}
	}
	if c.LockPath != "" && (!filepath.IsAbs(c.LockPath) || filepath.Clean(c.LockPath) != c.LockPath) {
		return fmt.Errorf("lock_path %q: want a clean absolute path (every caller of the backend must name the same file)", c.LockPath)
	}
	if c.Events.TokenEnv != "" && c.Events.TokenFile != "" {
		return errors.New("events.token_env and events.token_file are both set: name the token once")
	}
	if c.Events.TokenFile != "" && (!filepath.IsAbs(c.Events.TokenFile) || filepath.Clean(c.Events.TokenFile) != c.Events.TokenFile) {
		return fmt.Errorf("events.token_file %q: want a clean absolute path", c.Events.TokenFile)
	}
	if !gatewaytag.ValidPrefix(c.Events.GatewayTagPrefix) {
		return fmt.Errorf("events.gateway_tag_prefix %q: want at most 64 of [A-Za-z0-9._:/-]", c.Events.GatewayTagPrefix)
	}
	backends := []struct {
		at string
		b  Backend
	}{{"backends.local", c.Backends.Local}, {"backends.local_fallback", c.Backends.LocalFallback}, {"backends.cloud", c.Backends.Cloud}} // scrub-allow: config key paths, not host names
	for i, b := range c.Backends.Additional {
		backends = append(backends, struct {
			at string
			b  Backend
		}{fmt.Sprintf("backends.additional[%d]", i), b})
	}
	for _, e := range backends {
		if e.b.Endpoint != "" {
			if _, _, err := net.SplitHostPort(e.b.Endpoint); err != nil || strings.Contains(e.b.Endpoint, "/") {
				return fmt.Errorf("%s.endpoint %q: want host:port", e.at, e.b.Endpoint)
			}
		}
	}
	if cmd := c.BackendStatusCommand; len(cmd) > 0 && !filepath.IsAbs(cmd[0]) && strings.ContainsRune(cmd[0], '/') {
		return fmt.Errorf("backend_status_command[0] %q must be an absolute path or a bare program name", cmd[0])
	}
	return nil
}

// check holds the runner selection and each configured runner's block to their rules.
func (r Runner) check() error {
	if !r.Exec.IsZero() && !r.UsesExec() {
		return errors.New("runner.exec is set but runner.kind is neither exec nor profile")
	}
	if !r.Agent.IsZero() && !r.UsesAgent() {
		return errors.New("runner.agent is set but runner.kind is neither agent nor profile")
	}
	if !r.Profiles.IsZero() && r.Kind != RunnerKindProfile {
		return errors.New("runner.profiles is set but runner.kind is not profile")
	}
	switch r.Kind {
	case "":
		return nil
	case RunnerKindAgent:
		if len(r.Agent.ModelRoles) > 0 {
			return errors.New("runner.agent.model_roles is set but runner.kind is agent: under it a backend's home is the model role")
		}
		return r.Agent.check(RunnerKindAgent)
	case RunnerKindExec:
		return r.Exec.check(RunnerKindExec)
	case RunnerKindProfile:
		if err := r.Exec.check(RunnerKindProfile); err != nil {
			return err
		}
		if err := r.Agent.check(RunnerKindProfile); err != nil {
			return err
		}
		return r.Profiles.check()
	}
	return fmt.Errorf("runner.kind %q: the built-in kinds are agent, exec and profile", r.Kind)
}

func (a AgentRunner) check(kind string) error {
	if len(a.Body) == 0 || a.Launcher == "" || a.GatewayURL == "" {
		return fmt.Errorf("runner.kind %s needs runner.agent.launcher, body and gateway_url", kind)
	}
	if a.Launcher == "unit" {
		if a.GatewayKeyFile != "" {
			return errors.New("runner.agent.gateway_key_file: the unit launcher loads each profile's sealed key in its unit; the controller holds no agent key (ADR-0045 decision 6)")
		}
	} else {
		if a.GatewayKeyFile == "" {
			return errors.New("runner.agent.gateway_key_file: the development launcher needs the key its sessions present")
		}
		if !a.Unit.IsZero() {
			return errors.New("runner.agent.unit is set but runner.agent.launcher is not unit")
		}
	}
	if a.GatewayWaitSeconds < 0 || a.MaxUsageBytes < 0 || a.MaxResponseBytes < 0 {
		return errors.New("runner.agent.gateway_wait_seconds, max_usage_bytes and max_response_bytes must not be negative")
	}
	return nil
}

func (e ExecRunner) check(kind string) error {
	if len(e.Argv) == 0 {
		return fmt.Errorf("runner.kind %s needs runner.exec.argv", kind)
	}
	if e.MaxResponseBytes < 0 || e.KillGraceSeconds < 0 {
		return errors.New("runner.exec.max_response_bytes and kill_grace_seconds must not be negative")
	}
	return nil
}

// check holds the selection to its form: agent keys, each named once and by one list only, and a
// default that is a runner.
func (p RunnerProfiles) check() error {
	seen := map[string]string{}
	for _, l := range []struct {
		kind string
		keys []string
	}{{RunnerKindExec, p.Exec}, {RunnerKindAgent, p.Agent}} {
		for _, k := range l.keys {
			if k == "" || len(k) > profile.MaxAgentKeyLen || strings.TrimSpace(k) != k {
				return fmt.Errorf("runner.profiles.%s: %q is not an agent key", l.kind, k)
			}
			switch prev, dup := seen[k]; {
			case dup && prev == l.kind:
				return fmt.Errorf("runner.profiles.%s names %s twice", l.kind, k)
			case dup:
				return fmt.Errorf("runner.profiles: %s is named under both exec and agent: a profile has one runner (a module job unit's profile keeps the exec runner and gets no agent unit)", k)
			}
			seen[k] = l.kind
		}
	}
	switch p.Default {
	case "", RunnerKindExec, RunnerKindAgent:
	default:
		return fmt.Errorf("runner.profiles.default %q: want exec, agent, or nothing (a profile neither list names is then refused)", p.Default)
	}
	if len(seen) == 0 && p.Default == "" {
		return errors.New("runner.kind profile needs runner.profiles: name each profile under exec or agent, or set a default")
	}
	return nil
}

// PromptContractTexts returns the contracts every dispatch prompt carries: defaults (the built-in
// ones, prompt.DefaultContracts, which the caller passes so this package does not import the
// prompt builder) unless prompt_contracts replaces them, then prompt_contracts_append's files.
// Files are read relative to configDir unless absolute, one trailing newline dropped each. The
// result is never nil, so prompt.Input.Contracts takes it as it is; it is empty when the site
// opted out (prompt_contracts: [] and nothing appended).
func (c Config) PromptContractTexts(configDir string, defaults []string) ([]string, error) {
	read := func(key string, names []string) ([]string, error) {
		out := make([]string, 0, len(names))
		for _, name := range names {
			path := name
			if !filepath.IsAbs(path) {
				path = filepath.Join(configDir, path)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			out = append(out, strings.TrimSuffix(string(data), "\n"))
		}
		return out, nil
	}
	out := append([]string{}, defaults...)
	if c.PromptContracts != nil {
		var err error
		if out, err = read("prompt_contracts", c.PromptContracts); err != nil {
			return nil, err
		}
	}
	more, err := read("prompt_contracts_append", c.PromptContractsAppend)
	if err != nil {
		return nil, err
	}
	return append(out, more...), nil
}

// Registers returns the lessons and runbooks paths to load: both "" when lessons_disabled is set.
// Neither lessons_path nor lessons_disabled is an error (no silent switch-off), and so is
// lessons_disabled with a path, or runbooks_path without lessons_path.
func (c Config) Registers() (lessonsPath, runbooksPath string, err error) {
	if c.LessonsDisabled {
		if c.LessonsPath != "" || c.RunbooksPath != "" {
			return "", "", fmt.Errorf("lessons_disabled: true cannot be combined with lessons_path / runbooks_path")
		}
		return "", "", nil
	}
	if c.LessonsPath == "" {
		return "", "", fmt.Errorf("lessons_path is required (set it, or set lessons_disabled: true to run with no lessons/runbooks context)")
	}
	return c.LessonsPath, c.RunbooksPath, nil
}

// OpaqueExtension is the profile_extension_schemas value that carries a key unchecked.
const OpaqueExtension = "opaque"

// ProfileLoadOptions are the profile.LoadOptions this configuration describes, the same at start,
// on reload and for a profile check. Opaque extension keys are named in the second result, so the
// caller logs them at every load.
func (c Config) ProfileLoadOptions(configDir string) (profile.LoadOptions, []string, error) {
	exts, opaque, err := c.profileExtensions(configDir)
	if err != nil {
		return profile.LoadOptions{}, nil, err
	}
	tmpl, err := profile.ParseCursorTemplate(c.CursorFileTemplate)
	if err != nil {
		return profile.LoadOptions{}, nil, err
	}
	// Only the default for now: the cursor tool writes the store at the default layout and takes
	// no such setting, so any other template would inject a cursor that tool never touches.
	if tmpl.String() != profile.DefaultCursorTemplate {
		return profile.LoadOptions{}, nil, fmt.Errorf("cursor_file_template %q: only the default %s is supported until the cursor tool takes the same setting", c.CursorFileTemplate, profile.DefaultCursorTemplate)
	}
	dir := c.PromptDir
	if dir != "" && !filepath.IsAbs(dir) {
		dir = filepath.Join(configDir, dir)
	}
	return profile.LoadOptions{
		Zones:         c.zones,
		Extensions:    exts,
		PromptDir:     dir,
		StateFiles:    append([]string(nil), c.PromptStateFiles...),
		FactsCommands: c.FactsCommands,
	}, opaque, nil
}

// profileExtensions resolves profile_extensions and their schemas. Every listed name needs an
// entry, a schema or OpaqueExtension, and every entry a listed name: a key with no declared shape
// would load unchecked, so a typo inside it would pass silently.
func (c Config) profileExtensions(configDir string) ([]profile.Extension, []string, error) {
	listed := make(map[string]bool, len(c.ProfileExtensions))
	exts := make([]profile.Extension, 0, len(c.ProfileExtensions))
	var opaque []string
	for _, name := range c.ProfileExtensions {
		if name == "" || listed[name] {
			return nil, nil, fmt.Errorf("profile_extensions: empty or repeated name %q", name)
		}
		listed[name] = true
		node, ok := c.ProfileExtensionSchemas[name]
		if !ok {
			return nil, nil, fmt.Errorf("profile_extensions %s: no profile_extension_schemas entry (give it a schema, or the value %q to carry it unchecked)", name, OpaqueExtension)
		}
		if node.Kind == yaml.ScalarNode && node.ShortTag() == "!!str" && node.Value == OpaqueExtension {
			exts = append(exts, profile.Extension{Name: name, Opaque: true})
			opaque = append(opaque, name)
			continue
		}
		schema, err := loadExtensionSchema(node, configDir)
		if err != nil {
			return nil, nil, fmt.Errorf("profile_extension_schemas %s: %w", name, err)
		}
		exts = append(exts, profile.Extension{Name: name, Schema: schema})
	}
	names := make([]string, 0, len(c.ProfileExtensionSchemas))
	for name := range c.ProfileExtensionSchemas {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !listed[name] {
			return nil, nil, fmt.Errorf("profile_extension_schemas %s: not listed in profile_extensions", name)
		}
	}
	return exts, opaque, nil
}

// loadExtensionSchema parses an inline schema, or reads the schema file a string names.
func loadExtensionSchema(node yaml.Node, configDir string) (*profile.Schema, error) {
	if node.Kind == yaml.ScalarNode && node.ShortTag() == "!!str" {
		path := node.Value
		if !filepath.IsAbs(path) {
			path = filepath.Join(configDir, path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return profile.ParseSchema(&doc)
	}
	return profile.ParseSchema(&node)
}
