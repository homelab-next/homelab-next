// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentrunner "github.com/homelab-next/homelab-next/orchestrator/internal/runner/agent"
)

// TestMain lets the development launcher start a session's supervisor from this test binary, as
// it starts it from the controller's own (/proc/self/exe agent-supervisor).
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == agentrunner.SupervisorCommand {
		os.Exit(agentrunner.Supervise(os.Args[2:]))
	}
	os.Exit(m.Run())
}

// The runner blocks of a configuration whose runner is chosen per profile (ADR-0051 decision 18):
// the example's two profiles on the agent runner's development launcher.
const mixedDevRunner = "runner:\n  kind: profile\n  profiles:\n    exec: [dispatched]\n    agent: [collector, uptime-reader]\n" +
	"  exec: {argv: [/bin/true]}\n  agent:\n    launcher: development\n    unisolated: true\n" +
	"    body: [/bin/true]\n    gateway_url: 'http://" + loopback + ":4000'\n    gateway_key_file: KEY\n" +
	"    model_roles: {engine-a: main-reasoner}\n"

// mixedSite is siteConfig with the runner chosen per profile; the backend's home stays a path, as
// the exec runner reads it.
func mixedSite(t *testing.T, edit func(string) string) string {
	t.Helper()
	keyDir := t.TempDir()
	writeFile(t, filepath.Join(keyDir, "gateway.key"), "key-fictional\n", 0o600)
	cfg, _ := siteConfig(t, func(s string) string {
		s = replace("runner:\n  kind: exec\n  exec: {argv: [/bin/true]}\n", strings.Replace(mixedDevRunner, "KEY", filepath.Join(keyDir, "gateway.key"), 1))(s)
		s = replace("home: home-a", "home: /etc/homes/engine-a")(s)
		if edit != nil {
			s = edit(s)
		}
		return s
	})
	return cfg
}

// A configuration with both runners loads and checks clean, a selection entry no profile has is
// a note, and the backend's home is not held to the agent kind's rule (it is the exec runner's).
func TestCheck_ThePerProfileSelectionPasses(t *testing.T) {
	code, out, errs := runCmd(t, "check", "--config", mixedSite(t, nil))
	if code != exitOK || !strings.Contains(out, "controller config ok: 2 profiles") {
		t.Fatalf("check = %d\n%s%s", code, out, errs)
	}
	if !strings.Contains(errs, "note: runner.profiles.exec names dispatched, which no loaded profile has") {
		t.Fatalf("no note for the selection's unused entry:\n%s", errs)
	}
}

// What check refuses under the per-profile selection, each naming what is wrong.
func TestCheck_ThePerProfileSelectionsRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(string) string
		want string
	}{
		"a profile with no runner": {replace("    agent: [collector, uptime-reader]\n", "    agent: [triage]\n"), "profile collector has no runner"},
		"a profile under both":     {replace("    exec: [dispatched]\n", "    exec: [dispatched, collector]\n"), "collector is named under both exec and agent"},
		"no model role":            {replace("    model_roles: {engine-a: main-reasoner}\n", ""), `runner.agent.model_roles has no entry for backend "engine-a"`},
		"a model role that is a path": {replace("model_roles: {engine-a: main-reasoner}", "model_roles: {engine-a: /etc/homes/engine-a}"),
			"is not a model role"},
		"a model role for no backend": {replace("model_roles: {engine-a: main-reasoner}", "model_roles: {engine-a: main-reasoner, engine-z: other}"),
			`runner.agent.model_roles names "engine-z"`},
		"an undeclared unisolated launcher": {replace("    unisolated: true\n", ""), "unisolated: true"},
		"no exec block":                     {replace("  exec: {argv: [/bin/true]}\n", ""), "runner.kind profile needs runner.exec.argv"},
		"no selection":                      {replace("  profiles:\n    exec: [dispatched]\n    agent: [collector, uptime-reader]\n", ""), "runner.kind profile needs runner.profiles"},
		"a short stall":                     {replace("runner:\n", "runner:\n  stall_timeout_seconds: 3\n"), "runner.stall_timeout_seconds 3 is under"},
	} {
		code, out, errs := runCmd(t, "check", "--config", mixedSite(t, c.edit))
		if code != exitProblem || !strings.Contains(out+errs, c.want) {
			t.Errorf("%s: check = %d, want a refusal naming %q\n%s%s", name, code, c.want, out, errs)
		}
	}
	// a default gives the unnamed profile a runner
	if code, out, errs := runCmd(t, "check", "--config", mixedSite(t, replace("    agent: [collector, uptime-reader]\n", "    default: agent\n"))); code != exitOK {
		t.Fatalf("a default: check = %d\n%s%s", code, out, errs)
	}
}

// ADR-0051 decision 9's three bars hold for the agent runner beside the exec runner as they do
// for it alone: check without the declaration (above), check --production, and serve beyond
// loopback or on a host with agent units or users.
func TestThePerProfileSelection_KeepsTheDevelopmentLaunchersBars(t *testing.T) {
	code, out, errs := runCmd(t, "check", "--production", "--config", mixedSite(t, nil))
	if code != exitProblem || !strings.Contains(out+errs, "production configuration never runs it") {
		t.Fatalf("check --production = %d\n%s%s", code, out, errs)
	}
	for _, addr := range []string{":8088", "0.0.0.0:8088", "[::]:8088"} {
		cfg := mixedSite(t, replace("http_addr: "+loopbackBind, "http_addr: '"+addr+"'"))
		var b bytes.Buffer
		if code := serve([]string{"--config", cfg}, &b, &serveHooks{hostRoot: t.TempDir()}); code != exitProblem || !strings.Contains(b.String(), "beyond loopback") {
			t.Errorf("%s: serve = %d: %s", addr, code, b.String())
		}
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, "etc/passwd"), "hnx-agent-triage:x:990:990::/nonexistent:/usr/sbin/nologin\n", 0o644)
	var b bytes.Buffer
	if code := serve([]string{"--config", mixedSite(t, nil)}, &b, &serveHooks{hostRoot: root}); code != exitProblem || !strings.Contains(b.String(), "isolated sessions") {
		t.Fatalf("beside an agent user: serve = %d: %s", code, b.String())
	}
}

// mixedProfiles writes one profile file per agent key into a directory of its own.
func mixedProfiles(t *testing.T, keys ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, k := range keys {
		writeFile(t, filepath.Join(dir, k+".yaml"), "id: "+k+"-v1\nagent_key: "+k+"\ntoolsets: {real: notes, shadow: notes}\n"+
			"local_only: true\ndefault_task_description: A job.\n", 0o644)
	}
	return dir
}

// `controller agent-units` under the per-profile selection renders the agent runner's profiles
// only: the exec runner's profile gets no template and no grants file, and the polkit rule names
// no unit of it. The unit launcher's user-name rule is the agent profiles' too: an exec profile
// whose name would not fit a user is none of its business.
func TestAgentUnits_RenderOnlyTheAgentRunnersProfiles(t *testing.T) {
	long := "a-module-job-with-a-very-long-agent-key"
	profiles := mixedProfiles(t, "triage", "dispatched", long)
	unitRunner := "runner:\n  kind: profile\n  profiles:\n    exec: [dispatched, " + long + "]\n    agent: [triage]\n" +
		"  exec: {argv: [/bin/true]}\n  agent:\n    launcher: unit\n    body: [/usr/local/bin/runtime-body]\n" +
		"    gateway_url: 'http://" + loopback + ":4000'\n    model_roles: {engine-a: main-reasoner}\n"
	cfg, _ := siteConfig(t, func(s string) string {
		s = replace("runner:\n  kind: exec\n  exec: {argv: [/bin/true]}\n", unitRunner)(s)
		s = replace("profiles_dir: "+examples+"/mcp/clients/orchestrator/profiles\n", "profiles_dir: "+profiles+"\n")(s)
		return replace("grants_catalog: "+examples+"/mcp/clients/orchestrator/mcp_catalog.yaml\n", "")(s)
	})
	withSystemd(t, agentrunner.MinSystemd, nil)
	if code, out, errs := runCmd(t, "check", "--config", cfg); code != exitOK {
		t.Fatalf("check = %d\n%s%s", code, out, errs)
	}
	out := t.TempDir()
	code, stdout, errs := runCmd(t, "agent-units", "--config", cfg, "--out", out)
	if code != exitOK {
		t.Fatalf("agent-units = %d\n%s%s", code, stdout, errs)
	}
	want := []string{"etc/hnx-agent/triage/grants.json", agentrunner.RenderPolkitRule, "etc/systemd/system/hnx-agent-triage@.service"}
	if got := strings.Fields(stdout); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("rendered %v, want exactly %v", got, want)
	}
	rule, err := os.ReadFile(filepath.Join(out, agentrunner.RenderPolkitRule))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rule), "hnx-agent-(?:triage)@") || strings.Contains(string(rule), "dispatched") {
		t.Fatalf("the polkit rule names more than the agent runner's profile:\n%s", rule)
	}
	// a profile moved to the agent runner is one more name, and its too-long user is refused
	moved := replace("exec: [dispatched, "+long+"]\n    agent: [triage]", "exec: [dispatched]\n    agent: [triage, "+long+"]")
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, cfg, moved(string(raw)), 0o600)
	if code, out, errs := runCmd(t, "check", "--config", cfg); code != exitProblem || !strings.Contains(out+errs, "a user name is at most") {
		t.Fatalf("an agent profile whose user does not fit: check = %d\n%s%s", code, out, errs)
	}
}

// jobState polls GET /jobs/ID until the job ended, and returns its document.
func jobState(t *testing.T, base, id string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		req, _ := http.NewRequest(http.MethodGet, base+"/jobs/"+id, nil)
		req.Header.Set("Authorization", "Bearer token-one")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("job %s: %s", id, raw)
		}
		switch doc["state"] {
		case "done", "failed", "cancelled", "budget_killed":
			return doc
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s did not end: %s", id, raw)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func post(t *testing.T, url, body string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer token-one")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// One controller, one queue, one admission count: an exec profile's job and an agent profile's
// job queued together each run on their own runner (the exec command answers for one, the agent
// body for the other), and with a concurrency of 1 they never run at the same time. A profile
// reloaded with no runner is refused (the reason is in the controller's log, the answer says the
// loaded set stays), and it does.
func TestServe_AnExecProfileAndAnAgentProfileShareTheQueueAndTheAdmissionCount(t *testing.T) {
	profiles := mixedProfiles(t, "dispatched", "triage")
	work := t.TempDir()
	trace := filepath.Join(work, "trace")
	t.Setenv("HNX_MIXED_TRACE", trace)
	writeFile(t, filepath.Join(work, "gateway.key"), "key-fictional\n", 0o600)
	if err := os.Mkdir(filepath.Join(work, "runs"), 0o700); err != nil {
		t.Fatal(err)
	}
	// each session marks its start and its end in one file; the exec command answers on stdout,
	// the agent body in its run directory, with the usage stream's end record
	execCmd := `cat >/dev/null; echo "start $HNX_AGENT_KEY" >>"$HNX_MIXED_TRACE"; sleep 1; echo "end $HNX_AGENT_KEY" >>"$HNX_MIXED_TRACE"; echo "the exec runner ran $HNX_AGENT_KEY"`
	body := `echo "start agent" >>"$HNX_MIXED_TRACE"; sleep 1; echo "end agent" >>"$HNX_MIXED_TRACE"; printf 'the agent runner ran it\n' >"$HNX_RUN_DIR/answer"; printf '{"type":"end","turns":1}\n' >>"$HNX_RUN_DIR/usage.jsonl"`
	quote := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	mixed := "concurrency: 1\nrunner:\n  kind: profile\n  profiles:\n    exec: [dispatched]\n    agent: [triage]\n" +
		"  timeout_seconds: 60\n  run_dir_base: " + filepath.Join(work, "runs") + "\n  env_allowlist: [HNX_MIXED_TRACE]\n" +
		"  exec: {argv: [/bin/sh, -c, " + quote(execCmd) + "]}\n" +
		"  agent:\n    launcher: development\n    unisolated: true\n    body: [/bin/sh, -c, " + quote(body) + "]\n" +
		"    gateway_url: 'http://" + loopback + ":9'\n    gateway_key_file: " + filepath.Join(work, "gateway.key") + "\n" +
		"    model_roles: {engine-a: main-reasoner}\n"
	cfg, _ := siteConfig(t, func(s string) string {
		s = replace("runner:\n  kind: exec\n  exec: {argv: [/bin/true]}\n", mixed)(s)
		s = replace("home: home-a, needs_interlock: false", "home: /etc/homes/engine-a, max_concurrent: 1, needs_interlock: false")(s)
		s = replace("profiles_dir: "+examples+"/mcp/clients/orchestrator/profiles\n", "profiles_dir: "+profiles+"\n")(s)
		s = replace("lessons_path: "+examples+"/registers/lessons\nrunbooks_path: "+examples+"/registers/runbooks\n", "lessons_disabled: true\nprompt_contracts: []\n")(s)
		return replace("grants_catalog: "+examples+"/mcp/clients/orchestrator/mcp_catalog.yaml\n", "")(s)
	})
	if code, out, errs := runCmd(t, "check", "--config", cfg); code != exitOK {
		t.Fatalf("check = %d\n%s%s", code, out, errs)
	}
	base, _, _, _, _ := serveSite(t, cfg)
	if code := get(t, base+"/jobs", "token-one"); code != http.StatusOK {
		t.Fatalf("serve is not up: %d", code)
	}
	ids := map[string]string{}
	for _, key := range []string{"dispatched", "triage"} {
		code, raw := post(t, base+"/jobs", `{"agent_key": "`+key+`", "priority": 50, "idempotency_key": "mixed-`+key+`", "task_description": "A job."}`)
		var doc struct {
			RunID string `json:"run_id"`
		}
		if (code != http.StatusOK && code != http.StatusCreated) || json.Unmarshal(raw, &doc) != nil || doc.RunID == "" {
			t.Fatalf("submit %s = %d: %s", key, code, raw)
		}
		ids[key] = doc.RunID
	}
	for key, want := range map[string]string{"dispatched": "the exec runner ran dispatched", "triage": "the agent runner ran it"} {
		doc := jobState(t, base, ids[key])
		if answer, _ := doc["response_body"].(string); doc["state"] != "done" || strings.TrimSpace(answer) != want {
			t.Errorf("%s: state %v, answer %q, want done with %q (failed: %v)", key, doc["state"], answer, want, doc["local_failed_reason"])
		}
	}
	raw, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(strings.ReplaceAll(strings.TrimSpace(string(raw)), " ", ":"))
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "start:") || !strings.HasPrefix(lines[1], "end:") ||
		!strings.HasPrefix(lines[2], "start:") || !strings.HasPrefix(lines[3], "end:") ||
		lines[0][len("start:"):] != lines[1][len("end:"):] || lines[2][len("start:"):] != lines[3][len("end:"):] || lines[0] == lines[2] {
		t.Fatalf("the two sessions were not admitted one at a time, each once: %v", lines)
	}

	// a reloaded profile nobody chose a runner for is refused, and the loaded set stays
	writeFile(t, filepath.Join(profiles, "stranger.yaml"), "id: stranger-v1\nagent_key: stranger\ntoolsets: {real: notes, shadow: notes}\n"+
		"local_only: true\ndefault_task_description: A job.\n", 0o644)
	if code, raw := post(t, base+"/admin/reload-profiles", ""); code != http.StatusInternalServerError || !strings.Contains(string(raw), "the loaded profiles stay in force") {
		t.Fatalf("a reload with a profile that has no runner = %d: %s", code, raw)
	}
	if code, raw := post(t, base+"/jobs", `{"agent_key": "stranger", "priority": 50, "idempotency_key": "mixed-stranger", "task_description": "A job."}`); code != http.StatusNotFound {
		t.Fatalf("a job for the refused profile = %d: %s", code, raw)
	}
}
