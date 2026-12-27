// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
)

// zonesYAML is a fictional tree's zones, every key set.
const zonesYAML = `scope:
  denied_roots: [owner]
  findings_root: notes/findings/
  shared_write: [inbox/]
  reserved_names: [operator]
`

// scopeYAML is the zones and the API's tokens file: the least a configuration must say.
const scopeYAML = zonesYAML + "api_auth: {enabled: true, tokens_file: /etc/orchestrator/api-tokens.yaml}\n"

func mustParse(t *testing.T, body string) Config {
	t.Helper()
	cfg, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoad_ParsesTheNeutralKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controller.yaml")
	writeFile(t, path, scopeYAML+`
db_path: /var/lib/orchestrator/controller.db
http_addr: 127.0.0.1:8088
lock_path: /run/orchestrator/interlock.lock
backends:
  local:
    name: engine-a
    home: /etc/orchestrator/runner/local
    endpoint: engine-a.example.internal:8000
    weight: 2
    tags: [general]
    max_context: 131072
    max_concurrent: 4
    load_probe_urls: [http://engine-a.example.internal:8000/metrics]
    health_url: http://engine-a.example.internal:8000/health
    needs_interlock: false
  cloud: {name: cloud, home: /etc/orchestrator/runner/cloud}
  additional:
  - {name: engine-b, home: /etc/orchestrator/runner/b, endpoint: "198.51.100.7:8000"}
runner:
  timeout_seconds: 3600
  job_timeout_seconds: 7200
  stall_timeout_seconds: 600
  stall_poll_interval_seconds: 20
  liveness: progress
  max_turns: 80
  run_dir_base: /var/lib/orchestrator/runs
  env_allowlist: [LANG, LC_*]
  job_home_root: /var/lib/orchestrator/homes
interlock_wait_timeout_seconds: 600
grants_catalog: /etc/orchestrator/mcp_catalog.yaml
profiles_dir: /etc/orchestrator/profiles
backend_status_command: [/usr/local/bin/backend-status, --json]
lessons_path: /srv/notes/lessons
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBPath != "/var/lib/orchestrator/controller.db" || cfg.HTTPAddr != "127.0.0.1:8088" || cfg.LockPath == "" {
		t.Errorf("top level = %+v", cfg)
	}
	l := cfg.Backends.Local
	if l.Name != "engine-a" || l.Home == "" || l.Endpoint != "engine-a.example.internal:8000" || l.Weight != 2 || l.MaxContext != 131072 ||
		l.MaxConcurrent != 4 || len(l.LoadProbeURLs) != 1 || l.HealthURL == "" || l.InterlockRequired() {
		t.Errorf("local = %+v", l)
	}
	if !cfg.Backends.Cloud.InterlockRequired() || len(cfg.Backends.Additional) != 1 || cfg.Backends.Additional[0].Endpoint != "198.51.100.7:8000" {
		t.Errorf("backends = %+v", cfg.Backends)
	}
	want := Runner{TimeoutSeconds: 3600, JobTimeoutSeconds: 7200, StallTimeoutSeconds: 600, StallPollIntervalSeconds: 20, Liveness: "progress",
		MaxTurns: 80, RunDirBase: "/var/lib/orchestrator/runs", EnvAllowlist: []string{"LANG", "LC_*"}, JobHomeRoot: "/var/lib/orchestrator/homes"}
	if !reflect.DeepEqual(cfg.Runner, want) {
		t.Errorf("runner = %+v", cfg.Runner)
	}
	if cfg.InterlockWaitTimeoutSeconds != 600 || cfg.GrantsCatalog == "" || len(cfg.BackendStatusCommand) != 2 || len(cfg.Notices) != 0 {
		t.Errorf("config = %+v", cfg)
	}
	if !cfg.Zones().Validated() || cfg.Zones().FindingsRoot != "notes/findings/" || !cfg.Zones().ReservedName("operator") {
		t.Errorf("zones = %+v", cfg.Zones())
	}
}

func TestLoad_MissingFileIsAnError(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "absent.yaml")); err == nil {
		t.Fatal("a missing config file loaded")
	}
}

// Decoding is strict, and a repeated key is refused (a reader would see one value, a migration
// the other).
func TestParse_IsStrict(t *testing.T) {
	for name, body := range map[string]string{
		"unknown top-level key":  "db_pth: /x\n",
		"unknown nested key":     "runner: {timeout: 5}\n",
		"unknown backend key":    "backends: {local: {nam: a}}\n",
		"unknown scope key":      "scope: {denied_roots: [owner], findings_root: '', shared_write: [], reserved_names: [], extra: 1}\n",
		"repeated top-level key": "db_path: /a\ndb_path: /b\n",
		"repeated nested key":    "runner: {liveness: cpu, liveness: progress}\n",
		"not a mapping":          "- a\n",
	} {
		if _, err := Parse([]byte(scopeYAML + body)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// The scope block's keys are required by presence: an absent key would read as its empty value,
// and an empty value there is a decision. An explicit empty denied_roots also needs
// allow_no_denied_roots.
func TestParse_ScopeIsRequiredKeyByKey(t *testing.T) {
	if _, err := Parse([]byte("db_path: /x\n")); err == nil || !strings.Contains(err.Error(), "scope") {
		t.Fatalf("no scope block: %v", err)
	}
	full := map[string]string{"denied_roots": "[owner]", "findings_root": "notes/findings/", "shared_write": "[inbox/]", "reserved_names": "[]"}
	for _, leave := range scopeKeys {
		var b strings.Builder
		b.WriteString("scope:\n")
		for _, k := range scopeKeys {
			if k != leave {
				b.WriteString("  " + k + ": " + full[k] + "\n")
			}
		}
		if _, err := Parse([]byte(b.String())); err == nil || !strings.Contains(err.Error(), leave) {
			t.Errorf("scope without %s: %v", leave, err)
		}
	}
	none := "scope:\n  denied_roots: []\n  findings_root: ''\n  shared_write: []\n  reserved_names: []\n"
	if _, err := Parse([]byte(none)); err == nil {
		t.Error("an empty denied_roots loaded without allow_no_denied_roots")
	}
	cfg := mustParse(t, none+"  allow_no_denied_roots: true\napi_auth: {enabled: false}\n")
	if !cfg.Zones().Validated() || len(cfg.Zones().DeniedRoots) != 0 {
		t.Errorf("zones = %+v", cfg.Zones())
	}
	if _, err := Parse([]byte("scope:\n  denied_roots: [a/b]\n  findings_root: ''\n  shared_write: []\n  reserved_names: []\n")); err == nil {
		t.Error("a zones value pathscope refuses loaded")
	}
}

func TestParse_Checks(t *testing.T) {
	for name, body := range map[string]string{
		"liveness":          "runner: {liveness: sometimes}\n",
		"negative timeout":  "runner: {timeout_seconds: -1}\n",
		"negative turns":    "runner: {max_turns: -3}\n",
		"kv fraction":       "kv_budget_fraction: 1.5\n",
		"endpoint is a URL": "backends: {local: {endpoint: \"http://engine-a.example.internal:8000\"}}\n",
		"endpoint no port":  "backends: {additional: [{endpoint: engine-a.example.internal}]}\n",
		"relative command":  "backend_status_command: [bin/status]\n",
		"tag prefix comma":  "events: {gateway_tag_prefix: \"a,b\"}\n",
		"relative lock":     "lock_path: run/backend.lock\n",
		"unclean lock":      "lock_path: /run/x/../backend.lock\n",
		"tag prefix space":  "events: {gateway_tag_prefix: \"job \"}\n",
	} {
		if _, err := Parse([]byte(scopeYAML + body)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// TestRegisters_FailClosed: no built-in register paths and no silent switch-off.
func TestRegisters_FailClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		body             string
		lessons, runbook string
		wantErr          bool
	}{
		"unset":                   {body: "db_path: /tmp/x.db\n", wantErr: true},
		"runbooks only":           {body: "runbooks_path: /notes/runbooks\n", wantErr: true},
		"lessons":                 {body: "lessons_path: /notes/lessons\n", lessons: "/notes/lessons"},
		"both":                    {body: "lessons_path: /notes/lessons\nrunbooks_path: /notes/runbooks\n", lessons: "/notes/lessons", runbook: "/notes/runbooks"},
		"disabled":                {body: "lessons_disabled: true\n"},
		"disabled false":          {body: "lessons_disabled: false\n", wantErr: true},
		"disabled + lessons_path": {body: "lessons_disabled: true\nlessons_path: /notes/lessons\n", wantErr: true},
		"disabled + runbooks":     {body: "lessons_disabled: true\nrunbooks_path: /notes/runbooks\n", wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			l, r, err := mustParse(t, scopeYAML+tc.body).Registers()
			if (err != nil) != tc.wantErr || l != tc.lessons || r != tc.runbook {
				t.Fatalf("Registers() = %q, %q, %v", l, r, err)
			}
		})
	}
}

// Authentication is on unless the file turns it off.
func TestParse_APIAuthIsOnByDefault(t *testing.T) {
	if cfg := mustParse(t, zonesYAML+"api_auth: {tokens_file: /etc/orchestrator/api-tokens.yaml}\n"); !cfg.APIAuth.On() {
		t.Error("an api_auth block without enabled is off")
	}
	if cfg := mustParse(t, zonesYAML+"api_auth: {enabled: false}\n"); cfg.APIAuth.On() {
		t.Error("enabled: false is on")
	}
	for name, body := range map[string]string{"no block": "", "no tokens file": "api_auth: {enabled: true}\n", "blank tokens file": "api_auth: {tokens_file: \" \"}\n"} {
		_, err := Parse([]byte(zonesYAML + body))
		if err == nil || !strings.Contains(err.Error(), "tokens_file") || !strings.Contains(err.Error(), "enabled: false") {
			t.Errorf("%s: authentication on with no tokens = %v, want a refusal naming both remedies", name, err)
		}
	}
}

// Profiling needs authentication on; the per-caller cap is not negative.
func TestParse_APIPprofAndCap(t *testing.T) {
	cfg := mustParse(t, zonesYAML+"api_auth: {tokens_file: /etc/orchestrator/t.yaml}\napi_pprof: true\napi_max_unfinished_per_caller: 50\n")
	if !cfg.APIPprof || cfg.APIMaxUnfinishedPerCaller != 50 {
		t.Fatalf("parsed = %v %d", cfg.APIPprof, cfg.APIMaxUnfinishedPerCaller)
	}
	for name, body := range map[string]string{"pprof without auth": "api_auth: {enabled: false}\napi_pprof: true\n", "negative cap": "api_auth: {enabled: false}\napi_max_unfinished_per_caller: -1\n"} {
		if _, err := Parse([]byte(zonesYAML + body)); err == nil {
			t.Errorf("%s loaded", name)
		}
	}
}

func TestParse_APIAuthEventsAndAdmissionDefaults(t *testing.T) {
	cfg := mustParse(t, scopeYAML)
	if !cfg.APIAuth.On() || cfg.TokenWeightedAdmission || cfg.KVBudgetFraction != 0 || cfg.PrimaryFirst || cfg.Events.ForwarderURL != "" {
		t.Errorf("defaults = %+v", cfg)
	}
	cfg = mustParse(t, zonesYAML+"api_auth: {enabled: true, tokens_file: /etc/orchestrator/api-tokens.yaml}\n"+
		"events: {forwarder_url: https://events.example.internal/ingest, token_env: EVENTS_TOKEN, queue_size: 10, gateway_tag_prefix: \"job:\"}\n"+
		"token_weighted_admission: true\nkv_budget_fraction: 0.7\nprimary_first: true\n")
	if !cfg.APIAuth.On() || cfg.APIAuth.TokensFile == "" || cfg.Events.QueueSize != 10 || cfg.Events.Source != "" || cfg.Events.GatewayTagPrefix != "job:" ||
		!cfg.TokenWeightedAdmission || cfg.KVBudgetFraction != 0.7 || !cfg.PrimaryFirst {
		t.Errorf("parsed = %+v", cfg)
	}
}

// The configuration names no inference URL: the controller calls no backend itself (a runner
// session does, through the gateway), so every URL key is a probe, the event forwarder or the
// agent runner's pinned gateway (ADR-0051 decision 2: a gateway, never an engine); and no key
// names a product or the passthrough.
func TestTheConfigurationNamesNoInferenceURLAndNoProduct(t *testing.T) {
	probes := []string{"backends.local.health_url", "backends.local.load_probe_urls", "events.forwarder_url", "run_usage.gateway_url", "runner.agent.gateway_url"} // scrub-allow: config key paths, not host names
	var urls []string
	for _, k := range allKeys(reflect.TypeFor[Config](), "") {
		if strings.Contains(k, "url") && strings.HasPrefix(k, "backends.") {
			k = "backends.local." + k[strings.LastIndexByte(k, '.')+1:] // scrub-allow: config key paths, not host names
		}
		if strings.Contains(k, "url") && !slices.Contains(urls, k) {
			urls = append(urls, k)
		}
		for _, bad := range []string{"hermes", "passthrough", "openai", "api_key", "base_url"} {
			if strings.Contains(k, bad) {
				t.Errorf("config key %s names %q", k, bad)
			}
		}
	}
	slices.Sort(urls)
	slices.Sort(probes)
	if !slices.Equal(urls, probes) {
		t.Errorf("URL keys = %v, want only the probes, the forwarder and the gateway %v", urls, probes)
	}
}

// allKeys lists every YAML key path of a struct type.
func allKeys(t reflect.Type, at string) []string {
	var out []string
	for f := range t.Fields() {
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if name == "" || name == "-" {
			continue
		}
		out = append(out, at+name)
		ft := f.Type
		for ft.Kind() == reflect.Slice || ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if ft.Kind() == reflect.Struct && ft.PkgPath() == reflect.TypeFor[Config]().PkgPath() {
			out = append(out, allKeys(ft, at+name+".")...)
		}
	}
	return out
}

// TestPromptContractTexts: unset = the defaults; prompt_contracts replaces them and
// prompt_contracts_append adds after them, files read relative to the config's directory with one
// trailing newline dropped; a missing file is an error.
func TestPromptContractTexts(t *testing.T) {
	dir := t.TempDir()
	defaults := []string{"[built-in] one", "[built-in] two"}
	got, err := (Config{}).PromptContractTexts(dir, defaults)
	if err != nil || !slices.Equal(got, defaults) {
		t.Fatalf("unset = %q, %v; want the defaults", got, err)
	}
	got[0] = "changed"
	if defaults[0] != "[built-in] one" {
		t.Fatal("the result aliases the defaults")
	}
	writeFile(t, filepath.Join(dir, "a.md"), "[a] first\n")
	abs := filepath.Join(t.TempDir(), "b.md")
	writeFile(t, abs, "[b] second\n\n")
	if got, err = (Config{PromptContracts: []string{"a.md", abs}}).PromptContractTexts(dir, defaults); err != nil || !slices.Equal(got, []string{"[a] first", "[b] second\n"}) {
		t.Fatalf("replaced = %q, %v", got, err)
	}
	if got, err = (Config{PromptContractsAppend: []string{"a.md"}}).PromptContractTexts(dir, defaults); err != nil || !slices.Equal(got, []string{"[built-in] one", "[built-in] two", "[a] first"}) {
		t.Fatalf("appended = %q, %v", got, err)
	}
	if got, err = (Config{PromptContracts: []string{}, PromptContractsAppend: []string{"a.md"}}).PromptContractTexts(dir, defaults); err != nil || !slices.Equal(got, []string{"[a] first"}) {
		t.Fatalf("replaced by nothing, then appended = %q, %v", got, err)
	}
	for _, c := range []Config{{PromptContracts: []string{"missing.md"}}, {PromptContractsAppend: []string{"missing.md"}}} {
		if _, err := c.PromptContractTexts(dir, defaults); err == nil {
			t.Fatalf("%+v: a missing contract file must be an error", c)
		}
	}
}

// An explicit empty list is the opt-out: no contract, and the configuration loads.
func TestPromptContracts_EmptyListIsNone(t *testing.T) {
	cfg := mustParse(t, scopeYAML+"prompt_contracts: []\n")
	if got, err := cfg.PromptContractTexts(t.TempDir(), []string{"[d]"}); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("prompt_contracts: [] = %#v, %v; want empty, non-nil", got, err)
	}
	if got, err := mustParse(t, scopeYAML).PromptContractTexts(t.TempDir(), []string{"[d]"}); err != nil || !slices.Equal(got, []string{"[d]"}) {
		t.Fatalf("unset = %#v, %v; want the defaults", got, err)
	}
}

// TestProfileLoadOptions: the prompt-context lists become the profile loader's options (a
// relative prompt_dir is relative to the config's directory), the scope zones go with them, and
// extensions are data: a schema inline or in a file, or opaque, named so the caller logs it.
func TestProfileLoadOptions(t *testing.T) {
	dir := t.TempDir()
	cfg := mustParse(t, scopeYAML+`
prompt_dir: prompt
prompt_state_files: [/srv/notes/state.json]
facts_commands:
  example:
    argv: [/usr/local/bin/facts, --json]
    env: [EXAMPLE_ENDPOINT]
`)
	opts, opaque, err := cfg.ProfileLoadOptions(dir)
	if err != nil {
		t.Fatal(err)
	}
	if opts.PromptDir != filepath.Join(dir, "prompt") || !reflect.DeepEqual(opts.StateFiles, []string{"/srv/notes/state.json"}) ||
		!reflect.DeepEqual(opts.FactsCommands["example"], profile.FactsCommand{Argv: []string{"/usr/local/bin/facts", "--json"}, Env: []string{"EXAMPLE_ENDPOINT"}}) ||
		len(opts.Extensions) != 0 || len(opaque) != 0 || !opts.Zones.Validated() {
		t.Fatalf("opts = %+v, opaque %v", opts, opaque)
	}
	writeFile(t, filepath.Join(dir, "scope.schema.json"), `{"type": "array", "items": {"type": "string"}}`)
	cfg = mustParse(t, scopeYAML+`
profile_extensions: [example_opaque, example_inline, example_file]
profile_extension_schemas:
  example_opaque: opaque
  example_inline: {type: object, additionalProperties: false, properties: {n: {type: integer}}}
  example_file: scope.schema.json
`)
	opts, opaque, err = cfg.ProfileLoadOptions(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.Extensions) != 3 || !opts.Extensions[0].Opaque || opts.Extensions[1].Schema == nil || opts.Extensions[2].Schema == nil || !reflect.DeepEqual(opaque, []string{"example_opaque"}) {
		t.Fatalf("extensions = %+v, opaque %v", opts.Extensions, opaque)
	}
	for name, body := range map[string]string{
		"listed name with no entry":   "profile_extensions: [a]\n",
		"schema for an unlisted name": "profile_extensions: [a]\nprofile_extension_schemas: {a: opaque, b: {type: object}}\n",
		"unsupported keyword":         "profile_extensions: [a]\nprofile_extension_schemas: {a: {type: object, minProperties: 1}}\n",
		"missing schema file":         "profile_extensions: [a]\nprofile_extension_schemas: {a: nowhere.json}\n",
		"repeated name":               "profile_extensions: [a, a]\n",
		"opaque spelt otherwise":      "profile_extensions: [a]\nprofile_extension_schemas: {a: Opaque}\n",
	} {
		if _, _, err := mustParse(t, scopeYAML+body).ProfileLoadOptions(dir); err == nil {
			t.Errorf("%s: ProfileLoadOptions accepted it", name)
		}
	}
}

// TestProfileLoadOptions_CursorTemplateIsDefaultOnly: until the cursor tool takes the same
// setting, cursor_file_template accepts only the default (spelled out or unset).
func TestProfileLoadOptions_CursorTemplateIsDefaultOnly(t *testing.T) {
	for body, ok := range map[string]bool{
		"": true,
		"cursor_file_template: \"" + profile.DefaultCursorTemplate + "\"\n": true,
		"cursor_file_template: \"{root}/state/{agent_key}/memo.json\"\n":    false,
		"cursor_file_template: /abs/{agent_key}/c.json\n":                   false,
	} {
		opts, _, err := mustParse(t, scopeYAML+body).ProfileLoadOptions(t.TempDir())
		if (err == nil) != ok {
			t.Errorf("%q: err = %v, want ok=%v", body, err, ok)
		}
		if err == nil && opts.CursorTemplate.String() != profile.DefaultCursorTemplate {
			t.Errorf("%q: template %v", body, opts.CursorTemplate)
		}
	}
}

func TestRunner_KindAndExecBlock(t *testing.T) {
	cfg := mustParse(t, scopeYAML+"runner:\n  kind: exec\n  exec:\n    argv: [agent, -z, '{prompt}']\n    exit_classes: {75: concurrency-limited}\n")
	if cfg.Runner.Kind != RunnerKindExec || cfg.Runner.Exec.Argv[2] != "{prompt}" || cfg.Runner.Exec.ExitClasses[75] != "concurrency-limited" {
		t.Fatalf("runner = %+v", cfg.Runner)
	}
	if cfg := mustParse(t, scopeYAML); cfg.Runner.Kind != "" {
		t.Fatal("a configuration without a runner has a kind")
	}
	agent := mustParse(t, scopeYAML+"runner:\n  kind: agent\n  agent:\n    launcher: development\n    unisolated: true\n    body: [/opt/agent/body]\n"+
		"    exit_classes: {69: backend-fault}\n    gateway_url: 'http://gw.example.internal:4000'\n    gateway_key_file: /etc/agent/key\n    gateway_wait_seconds: 0.5\n")
	if a := agent.Runner.Agent; agent.Runner.Kind != RunnerKindAgent || !a.Unisolated || a.ExitClasses[69] != "backend-fault" || a.GatewayWaitSeconds != 0.5 {
		t.Fatalf("agent runner = %+v", agent.Runner)
	}
	for name, body := range map[string]string{
		"unknown kind":         "runner: {kind: harness}\n",
		"exec without argv":    "runner: {kind: exec}\n",
		"exec block, no kind":  "runner: {exec: {argv: [agent]}}\n",
		"agent block, no kind": "runner: {agent: {body: [/opt/agent]}}\n",
		"agent without body":   "runner: {kind: agent, agent: {launcher: development, gateway_url: 'http://gw.example.internal:4000', gateway_key_file: /k}}\n",
		"agent and exec":       "runner: {kind: agent, exec: {argv: [agent]}, agent: {launcher: development, body: [/opt/agent], gateway_url: 'http://gw.example.internal:4000', gateway_key_file: /k}}\n",
		"negative wait":        "runner: {kind: agent, agent: {launcher: development, body: [/opt/agent], gateway_url: 'http://gw.example.internal:4000', gateway_key_file: /k, gateway_wait_seconds: -1}}\n",
		"negative grace":       "runner: {kind: exec, exec: {argv: [agent], kill_grace_seconds: -1}}\n",
		"unknown exec key":     "runner: {kind: exec, exec: {argv: [agent], shell: true}}\n",
	} {
		if _, err := Parse([]byte(scopeYAML + body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// runner.kind profile (ADR-0051 decision 18): both runners' blocks, and which runs each profile.
func TestRunner_KindProfile(t *testing.T) {
	const blocks = "  exec: {argv: [/opt/dispatch]}\n  agent:\n    launcher: unit\n    body: [/opt/agent/body]\n" +
		"    gateway_url: 'http://gw.example.internal:4000'\n    model_roles: {engine-a: main-reasoner}\n"
	cfg := mustParse(t, scopeYAML+"runner:\n  kind: profile\n  profiles:\n    exec: [collect, enrich]\n    agent: [triage]\n"+blocks)
	r := cfg.Runner
	if r.Kind != RunnerKindProfile || !r.UsesExec() || !r.UsesAgent() || r.Agent.ModelRoles["engine-a"] != "main-reasoner" {
		t.Fatalf("runner = %+v", r)
	}
	for key, want := range map[string]string{"collect": RunnerKindExec, "enrich": RunnerKindExec, "triage": RunnerKindAgent} {
		if got, ok := r.RunnerOf(key); !ok || got != want {
			t.Errorf("RunnerOf(%s) = %q, %v, want %s", key, got, ok, want)
		}
	}
	if got, ok := r.RunnerOf("stranger"); ok {
		t.Errorf("a profile neither list names runs on %q with no default", got)
	}
	withDefault := mustParse(t, scopeYAML+"runner:\n  kind: profile\n  profiles:\n    exec: [collect]\n    default: agent\n"+blocks)
	if got, ok := withDefault.Runner.RunnerOf("stranger"); !ok || got != RunnerKindAgent {
		t.Errorf("with a default, RunnerOf = %q, %v", got, ok)
	}
	// the single kinds give every profile their one runner, and use only it
	exec := mustParse(t, scopeYAML+"runner:\n  kind: exec\n  exec: {argv: [agent]}\n").Runner
	if got, ok := exec.RunnerOf("anything"); !ok || got != RunnerKindExec || exec.UsesAgent() || !exec.UsesExec() {
		t.Errorf("kind exec: RunnerOf = %q, %v", got, ok)
	}
	if got, ok := (Runner{}).RunnerOf("anything"); ok {
		t.Errorf("no kind: RunnerOf = %q", got)
	}
	const exec1, agent1 = "exec: {argv: [/opt/dispatch]}", "agent: {launcher: unit, body: [/opt/agent], gateway_url: 'http://gw.example.internal:4000'}"
	for name, body := range map[string]string{
		"no selection":              "runner: {kind: profile, " + exec1 + ", " + agent1 + "}\n",
		"a profile under both":      "runner: {kind: profile, profiles: {exec: [a, b], agent: [b]}, " + exec1 + ", " + agent1 + "}\n",
		"a profile twice":           "runner: {kind: profile, profiles: {exec: [a, a]}, " + exec1 + ", " + agent1 + "}\n",
		"an empty key":              "runner: {kind: profile, profiles: {agent: ['']}, " + exec1 + ", " + agent1 + "}\n",
		"an unknown default":        "runner: {kind: profile, profiles: {default: harness}, " + exec1 + ", " + agent1 + "}\n",
		"no exec block":             "runner: {kind: profile, profiles: {agent: [a]}, " + agent1 + "}\n",
		"no agent block":            "runner: {kind: profile, profiles: {exec: [a]}, " + exec1 + "}\n",
		"a selection, kind exec":    "runner: {kind: exec, profiles: {exec: [a]}, " + exec1 + "}\n",
		"a selection, kind agent":   "runner: {kind: agent, profiles: {agent: [a]}, " + agent1 + "}\n",
		"model roles, kind agent":   "runner: {kind: agent, agent: {launcher: unit, body: [/opt/agent], gateway_url: 'http://gw.example.internal:4000', model_roles: {engine-a: main}}}\n",
		"an unknown selection key":  "runner: {kind: profile, profiles: {exec: [a], unit: [b]}, " + exec1 + ", " + agent1 + "}\n",
		"a key file, unit launcher": "runner: {kind: profile, profiles: {agent: [a]}, " + exec1 + ", agent: {launcher: unit, body: [/opt/agent], gateway_url: 'http://gw.example.internal:4000', gateway_key_file: /k}}\n",
	} {
		if _, err := Parse([]byte(scopeYAML + body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestRegisterPromptKeys: the keys that tune what the register block carries are bounded, and
// unset they leave today's behaviour (every active lesson, no systems bonus, no key-ring block,
// two full runbooks).
func TestRegisterPromptKeys(t *testing.T) {
	cfg := mustParse(t, scopeYAML+"lessons_path: /notes/lessons\n")
	if cfg.RunbooksFullCount() != DefaultRunbooksFull || cfg.LessonsUnfixedStatuses != nil || cfg.KeyringDir != "" || cfg.ProfileSystemsFile != "" {
		t.Errorf("defaults: %+v", cfg)
	}
	ok := mustParse(t, scopeYAML+"lessons_path: /notes/lessons\nlessons_unfixed_statuses: [open, partial]\nrunbooks_full: 0\nkeyring_dir: keyring\nprofile_systems_file: ps.yml\n")
	if ok.RunbooksFullCount() != 0 || len(ok.LessonsUnfixedStatuses) != 2 || ok.KeyringDir != "keyring" || ok.ProfileSystemsFile != "ps.yml" {
		t.Errorf("parsed: %+v", ok)
	}
	for name, body := range map[string]string{
		"empty statuses":     "lessons_path: /l\nlessons_unfixed_statuses: []\n",
		"bad status":         "lessons_path: /l\nlessons_unfixed_statuses: [Open]\n",
		"repeated status":    "lessons_path: /l\nlessons_unfixed_statuses: [open, open]\n",
		"negative full":      "lessons_path: /l\nrunbooks_full: -1\n",
		"too many full":      "lessons_path: /l\nrunbooks_full: 5\n",
		"disabled+statuses":  "lessons_disabled: true\nlessons_unfixed_statuses: [open]\n",
		"disabled+systems":   "lessons_disabled: true\nprofile_systems_file: ps.yml\n",
		"statuses not a map": "lessons_path: /l\nlessons_unfixed_statuses: open\n",
	} {
		if _, err := Parse([]byte(scopeYAML + body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestReferenceFactsKeys: the facts need the profile systems file, their limits are bounded, and
// unset nothing is carried.
func TestReferenceFactsKeys(t *testing.T) {
	base := scopeYAML + "lessons_path: /l\nprofile_systems_file: ps.yml\n"
	if c := mustParse(t, base); c.ReferenceFactsFile != "" || c.ReferenceFactsAgents != nil {
		t.Errorf("defaults: %+v", c)
	}
	c := mustParse(t, base+"reference_facts_file: facts.yml\n")
	if n, chars := c.ReferenceFactsLimits(); n != DefaultReferenceFactsMax || chars != DefaultReferenceFactsMaxChars {
		t.Errorf("limits %d %d", n, chars)
	}
	c = mustParse(t, base+"reference_facts_file: facts.yml\nreference_facts_agents: [a, b]\nreference_facts_max: 5\nreference_facts_max_chars: 900\n")
	if n, chars := c.ReferenceFactsLimits(); n != 5 || chars != 900 || len(c.ReferenceFactsAgents) != 2 {
		t.Errorf("parsed: %+v", c)
	}
	for name, body := range map[string]string{
		"no systems file":     scopeYAML + "lessons_path: /l\nreference_facts_file: facts.yml\n",
		"agents alone":        base + "reference_facts_agents: [a]\n",
		"limit alone":         base + "reference_facts_max: 5\n",
		"characters alone":    base + "reference_facts_max_chars: 500\n",
		"negative":            base + "reference_facts_file: f\nreference_facts_max: -1\n",
		"too many":            base + "reference_facts_file: f\nreference_facts_max: 41\n",
		"negative characters": base + "reference_facts_file: f\nreference_facts_max_chars: -1\n",
		"too many characters": base + "reference_facts_file: f\nreference_facts_max_chars: 10001\n",
		"an agent twice":      base + "reference_facts_file: f\nreference_facts_agents: [a, a]\n",
		"an empty agent":      base + "reference_facts_file: f\nreference_facts_agents: ['']\n",
	} {
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParse_FindingsCheck(t *testing.T) {
	for _, v := range []string{"", "enforce", "record"} {
		if c := mustParse(t, scopeYAML+"findings_check: \""+v+"\"\n"); c.FindingsCheck != v {
			t.Errorf("findings_check = %q, want %q", c.FindingsCheck, v)
		}
	}
	for _, v := range []string{"off", "Record", "shadow"} {
		if _, err := Parse([]byte(scopeYAML + "findings_check: " + v + "\n")); err == nil {
			t.Errorf("findings_check %q loaded", v)
		}
	}
}

func TestTheBrokersRunKeysAreChecked(t *testing.T) {
	gateway := &TokenKeys{SigningKid: "g1", Keys: map[string]SecretRef{"g1": {Env: "EXAMPLE_G"}}}
	broker := func(signing string, envs ...string) *TokenKeys {
		k := &TokenKeys{SigningKid: signing, Keys: map[string]SecretRef{}}
		for i, env := range envs {
			k.Keys[fmt.Sprintf("b%d", i+1)] = SecretRef{Env: env}
		}
		return k
	}
	ok := Config{RunTokens: &RunTokens{Gateway: gateway, Broker: broker("b1", "EXAMPLE_B")}}
	if err := ok.checkRunBlocks(); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]*TokenKeys{
		"three keys":      broker("b1", "EXAMPLE_B", "EXAMPLE_C", "EXAMPLE_D"),
		"no signing key":  broker("b9", "EXAMPLE_B"),
		"two sources":     {SigningKid: "b1", Keys: map[string]SecretRef{"b1": {Env: "EXAMPLE_B", File: "/x"}}},
		"a gateway's key": broker("b1", "EXAMPLE_G"),
	} {
		c := Config{RunTokens: &RunTokens{Gateway: gateway, Broker: b}}
		if err := c.checkRunBlocks(); err == nil || !strings.Contains(err.Error(), "run_tokens.broker") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
