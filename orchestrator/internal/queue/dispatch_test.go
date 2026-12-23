// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/accept"
	"github.com/homelab-next/homelab-next/orchestrator/internal/grants"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner/runnertest"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// The findings check: a profile whose path scope has a findings prefix per lane files one finding
// per run, so a clean exit that wrote nothing there fails.
const findingsProfile = "path_scope:\n  writable_prefixes: [notes/findings/watcher/, notes/findings/watcher-shadow/]\n"

// writeFinding writes a finding into dir/prefix during the session, then answers.
func writeFinding(root, prefix string) runnertest.Step {
	return func(ctx context.Context, s runner.Session) (*runner.Result, error) {
		dir := filepath.Join(root, prefix)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, s.RunID+".md"), []byte("finding"), 0o600); err != nil {
			return nil, err
		}
		return &runner.Result{Response: "filed"}, nil
	}
}

func findingsRig(t *testing.T, step runnertest.Step, root string) *rig {
	return newRig(t, rigOptions{runner: runnertest.New(step), profiles: profileWith(findingsProfile),
		tweak: func(c *Config) { c.TreeRoot = root }})
}

func TestScheduler_CleanExitWithNoFindingIsMarkedFailedWhenVerified(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "notes/findings/watcher"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := findingsRig(t, runnertest.Answer("I did it, honestly"), root)
	r.submit("run-1", defaultProfile)
	r.tick()
	j := r.job("run-1")
	if j.State != store.StateFailed || j.FailureClass != store.FailureHandlerError || j.ResponseBody != "" ||
		!strings.HasPrefix(j.LocalFailedReason, "handler-error: the run ended cleanly but wrote nothing") {
		t.Fatalf("job = %s %q %q response=%q", j.State, j.FailureClass, j.LocalFailedReason, j.ResponseBody)
	}
}

func TestScheduler_CleanExitWithFindingWrittenStaysDone(t *testing.T) {
	root := t.TempDir()
	r := findingsRig(t, writeFinding(root, "notes/findings/watcher/"), root)
	r.submit("run-1", defaultProfile)
	r.tick()
	if j := r.job("run-1"); j.State != store.StateDone {
		t.Fatalf("job = %s %q", j.State, j.LocalFailedReason)
	}
}

// A file older than the dispatch is not this run's finding.
func TestScheduler_OldFindingDoesNotCount(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "notes/findings/watcher")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, "yesterday.md")
	if err := os.WriteFile(old, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	r := findingsRig(t, runnertest.Answer("done"), root)
	r.submit("run-1", defaultProfile)
	r.tick()
	if j := r.job("run-1"); j.State != store.StateFailed {
		t.Fatalf("an old file counted: %s", j.State)
	}
}

// The findings directory not existing at all means nothing was ever written there.
func TestScheduler_CleanExitWithMissingFindingsDirIsMarkedFailed(t *testing.T) {
	r := findingsRig(t, runnertest.Answer("done"), t.TempDir())
	r.submit("run-1", defaultProfile)
	r.tick()
	if j := r.job("run-1"); j.State != store.StateFailed {
		t.Fatalf("job = %s", j.State)
	}
}

// Without a tree root, or for a profile with no findings prefix, nothing is checked.
func TestScheduler_VerificationDisabledByDefaultPreservesOldBehavior(t *testing.T) {
	r := newRig(t, rigOptions{profiles: profileWith(findingsProfile)})
	r.submit("run-1", defaultProfile)
	r.tick()
	if j := r.job("run-1"); j.State != store.StateDone {
		t.Fatalf("with no tree root: %s", j.State)
	}
	r2 := newRig(t, rigOptions{tweak: func(c *Config) { c.TreeRoot = t.TempDir() }})
	r2.submit("run-2", defaultProfile)
	r2.tick()
	if j := r2.job("run-2"); j.State != store.StateDone {
		t.Fatalf("with no findings prefix: %s", j.State)
	}
}

// A shadow run is checked in its lane's own directory: a real finding never counts for it.
func TestScheduler_VerifyFindingWrittenLooksInTheLanesDirectory(t *testing.T) {
	root := t.TempDir()
	r := findingsRig(t, writeFinding(root, "notes/findings/watcher/"), root)
	j := &store.Job{RunID: "run-s", AgentKey: defaultProfile, Priority: 50, State: store.StateQueued, Shadow: true,
		CreatedAt: time.Now().UTC(), TaskDescription: "t"}
	if err := r.st.CreateJob(j); err != nil {
		t.Fatal(err)
	}
	r.tick()
	if got := r.job("run-s"); got.State != store.StateFailed {
		t.Fatalf("a real-lane finding counted for a shadow run: %s", got.State)
	}
	r2 := findingsRig(t, writeFinding(root, "notes/findings/watcher-shadow/"), root)
	if err := r2.st.CreateJob(j); err != nil {
		t.Fatal(err)
	}
	r2.tick()
	if got := r2.job("run-s"); got.State != store.StateDone {
		t.Fatalf("a shadow finding did not count: %s", got.State)
	}
}

// A link in place of the prefix's directory is never followed: the check fails, whatever the
// link's target holds.
func TestScheduler_FindingsCheckRefusesALinkedPrefix(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "notes/findings"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "notes/findings/watcher")); err != nil {
		t.Fatal(err)
	}
	r := findingsRig(t, writeFinding(outside, ""), root)
	r.submit("run-1", defaultProfile)
	r.tick()
	if j := r.job("run-1"); j.State != store.StateFailed {
		t.Fatalf("a finding behind a linked prefix counted: %s", j.State)
	}
	inside := filepath.Join(root, "notes/elsewhere")
	if err := os.MkdirAll(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "notes/findings/watcher")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(inside, filepath.Join(root, "notes/findings/watcher")); err != nil {
		t.Fatal(err)
	}
	r2 := findingsRig(t, writeFinding(inside, ""), root)
	r2.submit("run-2", defaultProfile)
	r2.tick()
	if j := r2.job("run-2"); j.State != store.StateFailed {
		t.Fatalf("a link inside the root counted: %s", j.State)
	}
}

// A file dated in the future is no proof the run wrote it.
func TestScheduler_FutureDatedFindingDoesNotCount(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "notes/findings/watcher")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "planted.md")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(24 * time.Hour)
	if err := os.Chtimes(f, later, later); err != nil {
		t.Fatal(err)
	}
	r := findingsRig(t, runnertest.Answer("done"), root)
	r.submit("run-1", defaultProfile)
	r.tick()
	if j := r.job("run-1"); j.State != store.StateFailed {
		t.Fatalf("a future-dated file counted: %s", j.State)
	}
}

const testCatalog = `kinds:
  notes:
    command: /usr/local/bin/notes-mcp
    env: {NOTES_TIER: local}
    allowed_env: [NOTES_NAME]
    free_env: {NOTES_NAME: name}
  collector:
    command: /usr/local/bin/collector-mcp
    allowed_env: [COLLECTOR_NAME]
    free_env: {COLLECTOR_NAME: name}
`

const grantsProfile = `grants:
  real: [{name: notes-real, kind: notes, env: {NOTES_NAME: real}}, {name: collector-real, kind: collector}]
  shadow: [{name: notes-shadow, kind: notes, env: {NOTES_NAME: shadow}}]
`

func grantsRig(t *testing.T, run runner.Runner, extra string) *rig {
	t.Helper()
	cat, err := grants.ParseCatalog([]byte(testCatalog), testZones)
	if err != nil {
		t.Fatal(err)
	}
	return newRig(t, rigOptions{runner: run, profiles: profileWith(grantsProfile + extra), tweak: func(c *Config) { c.Grants = cat }})
}

// A profile with grants gets exactly its lane's rendered servers, and its toolsets are their
// names.
func TestScheduler_GrantsEnabled_JobSeesOnlyItsGrantedServers(t *testing.T) {
	run := runnertest.New()
	r := grantsRig(t, run, "")
	r.submit("run-1", defaultProfile)
	r.tick()
	s := run.Sessions()
	if len(s) != 1 || len(s[0].Servers) != 2 || s[0].Servers["notes-real"].Command != "/usr/local/bin/notes-mcp" ||
		s[0].Servers["notes-real"].Env["NOTES_NAME"] != "real" || !reflect.DeepEqual(s[0].Toolsets, []string{"collector-real", "notes-real"}) {
		t.Fatalf("session = %+v", s)
	}
}

// A profile with no grants block passes nil servers: the runner's own default set.
func TestScheduler_GrantsDisabled_DispatchUnchanged(t *testing.T) {
	run := runnertest.New()
	cat, _ := grants.ParseCatalog([]byte(testCatalog), testZones)
	r := newRig(t, rigOptions{runner: run, tweak: func(c *Config) { c.Grants = cat }})
	r.submit("run-1", defaultProfile)
	r.tick()
	if s := run.Sessions(); len(s) != 1 || s[0].Servers != nil || !reflect.DeepEqual(s[0].Toolsets, []string{"notes", "web"}) {
		t.Fatalf("session = %+v", s)
	}
}

// Every attempt of a max_attempts retry carries the same servers.
func TestScheduler_GrantsApplyToEveryRetryAttempt(t *testing.T) {
	run := runnertest.New(runnertest.Fail(runner.TurnFailed, "a"), runnertest.Answer("ok"))
	r := grantsRig(t, run, "max_attempts: 2\n")
	r.submit("run-1", defaultProfile)
	r.tick()
	s := run.Sessions()
	if len(s) != 2 || !reflect.DeepEqual(s[0].Servers, s[1].Servers) || len(s[1].Servers) != 2 {
		t.Fatalf("sessions = %+v", s)
	}
}

// A profile with grants and no catalog configured fails before any session.
func TestScheduler_GrantsWithoutACatalogFail(t *testing.T) {
	run := runnertest.New()
	r := newRig(t, rigOptions{runner: run, profiles: profileWith(grantsProfile)})
	r.submit("run-1", defaultProfile)
	r.tick()
	if j := r.job("run-1"); j.State != store.StateFailed || !strings.Contains(j.LocalFailedReason, "no grants catalog") || len(run.Sessions()) != 0 {
		t.Fatalf("job = %s %q, %d sessions", j.State, j.LocalFailedReason, len(run.Sessions()))
	}
}

// The prompt carries the contracts it was given (default ones when none are), and its provenance
// is stored.
func TestScheduler_PromptCarriesTheContracts(t *testing.T) {
	run := runnertest.New()
	r := newRig(t, rigOptions{runner: run, tweak: func(c *Config) { c.Contracts = nil }})
	r.submit("run-1", defaultProfile)
	r.tick()
	p := run.Sessions()[0].Prompt
	if !strings.Contains(p, "[required-tool-call]") || !strings.Contains(p, "[loop-detection]") {
		t.Fatalf("the default contracts are missing: %q", p)
	}
}

func TestPrepare_SuppliedTaskIsAddedUnderTheCharter(t *testing.T) {
	const heading = "## Task for this run\n\ntasks/x.md"
	cases := []struct {
		name, profile, task string
		wantPrefix          string
		wantHeading         bool
		wantErr             string
	}{
		{"charter and task", "default_task_description: CHARTER\n", "tasks/x.md", "CHARTER\n\n" + heading, true, ""},
		{"charter only", "default_task_description: CHARTER\n", "", "CHARTER", false, ""},
		{"task only", "", "tasks/x.md", "tasks/x.md", false, ""},
		{"neither", "", "", "", false, "needs a task_description"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, rigOptions{profiles: profileWith(c.profile)})
			prof, err := r.sch.resolve(defaultProfile)
			if err != nil {
				t.Fatal(err)
			}
			job := &store.Job{RunID: "run-prep", AgentKey: defaultProfile, TaskDescription: c.task}
			d, reason := r.sch.prepare(context.Background(), job, prof)
			if c.wantErr != "" {
				if d != nil || !strings.Contains(reason, c.wantErr) {
					t.Fatalf("want the error %q, got dispatch=%v reason=%q", c.wantErr, d != nil, reason)
				}
				return
			}
			if reason != "" {
				t.Fatalf("prepare failed: %s", reason)
			}
			p := d.session.Prompt
			if !strings.HasPrefix(p, c.wantPrefix) {
				t.Fatalf("prompt does not start with %q:\n%s", c.wantPrefix, p)
			}
			if got := strings.Contains(p, "## Task for this run"); got != c.wantHeading {
				t.Fatalf("heading present = %v, want %v:\n%s", got, c.wantHeading, p)
			}
			if c.name == "charter only" && !strings.HasPrefix(p, "CHARTER\n\n") && p != "CHARTER" {
				t.Fatalf("charter-only prompt must carry the charter alone as its task part:\n%s", p)
			}
		})
	}
}

// The scheduler hands the prompt builder its key-ring directory, so the block reaches the session
// after the task; a profile with no key-ring file still runs.
func TestScheduler_PromptCarriesTheKeyRing(t *testing.T) {
	dir := t.TempDir()
	body := "schema_version: 1\nagent_key: " + defaultProfile + "\nlane: real\nprofile_id: p-v1\ntoolset: t\nlocal_only: true\nmcp_servers: []\n" +
		"lake: {schemas: [], tables: [], max_rows: 0, timeout_s: 0}\nvault: {findings_prefix: '', readable: [], writable: []}\n" +
		"repo: {files: [], prefixes: []}\ncannot: [x]\nsystems: []\nhuman_text: |-\n  KEY RING for the test agent.\n"
	if err := os.WriteFile(filepath.Join(dir, defaultProfile+".real.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	run := runnertest.New()
	r := newRig(t, rigOptions{runner: run, tweak: func(c *Config) { c.KeyringDir = dir }})
	r.submit("run-1", defaultProfile)
	r.tick()
	s := run.Sessions()
	if len(s) != 1 || !strings.Contains(s[0].Prompt, "[key-ring] KEY RING for the test agent.") {
		t.Fatalf("prompt = %+v", s)
	}
	run2 := runnertest.New()
	r2 := newRig(t, rigOptions{runner: run2, tweak: func(c *Config) { c.KeyringDir = t.TempDir() }})
	r2.submit("run-1", defaultProfile)
	r2.tick()
	if j := r2.job("run-1"); len(run2.Sessions()) != 1 || strings.Contains(run2.Sessions()[0].Prompt, "[key-ring]") || j.State == store.StateFailed {
		t.Fatalf("a missing key-ring file must not fail the job: %s", j.State)
	}
}

// The scheduler gives the prompt builder the facts file and the profile's systems: the run's record
// names the facts it was given. A broken file, or an agent outside reference_facts_agents, runs
// without them, and only the broken file leaves a notice in the record.
func TestScheduler_PromptCarriesReferenceFacts(t *testing.T) {
	file := filepath.Join(t.TempDir(), "facts.yml")
	write := func(body string) {
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	good := "schema_version: 1\nfacts:\n- {id: a-fact, audience: agents, systems: [edge], text: The edge reloads.}\n" +
		"- {id: b-fact, audience: seat, systems: [edge], text: Not for agents.}\n"
	for name, c := range map[string]struct {
		body        string
		agents      []string
		ids, notice string
	}{
		"every agent":   {good, nil, "a-fact", ""},
		"this agent":    {good, []string{defaultProfile}, "a-fact", ""},
		"another agent": {good, []string{"someone-else"}, "", ""},
		"broken file":   {"{{{", nil, "", "no reference facts: "},
	} {
		write(c.body)
		run := runnertest.New()
		r := newRig(t, rigOptions{runner: run, tweak: func(q *Config) {
			q.ReferenceFactsFile, q.ReferenceFactsAgents, q.MaxFacts, q.MaxFactChars = file, c.agents, 12, 2500
			q.ProfileSystems = map[string][]string{defaultProfile: {"edge"}}
		}})
		r.submit("run-1", defaultProfile)
		r.tick()
		j, s := r.job("run-1"), run.Sessions()
		if len(s) != 1 || j.State == store.StateFailed {
			t.Fatalf("%s: %d sessions, %s", name, len(s), j.State)
		}
		if j.InjectedFacts != c.ids || !strings.HasPrefix(j.FactsNotice, c.notice) || (c.notice == "") != (j.FactsNotice == "") {
			t.Errorf("%s: record = %q, %q", name, j.InjectedFacts, j.FactsNotice)
		}
		if p := s[0].Prompt; strings.Contains(p, "- a-fact: The edge reloads.") != (c.ids != "") || strings.Contains(p, "Not for agents") {
			t.Errorf("%s: prompt:\n%s", name, p)
		}
	}
}

// findings_check record: the same run is logged and stays done.
func TestScheduler_FindingsCheckRecordOnlyFailsNothing(t *testing.T) {
	var logged []string
	root := t.TempDir()
	r := newRig(t, rigOptions{runner: runnertest.New(runnertest.Answer("done")), profiles: profileWith(findingsProfile),
		tweak: func(c *Config) {
			c.TreeRoot, c.FindingsRecordOnly = root, true
			c.Log = func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
		}})
	r.submit("run-1", defaultProfile)
	r.tick()
	if j := r.job("run-1"); j.State != store.StateDone || j.FailureClass != "" {
		t.Fatalf("job = %s %q %q", j.State, j.FailureClass, j.LocalFailedReason)
	}
	if !strings.Contains(strings.Join(logged, "\n"), "it would fail (findings_check: record)") {
		t.Fatalf("not logged: %q", logged)
	}
}

// A contract whose finding check allows none exempts a quiet run; one that wants a finding does not.
func TestScheduler_AContractThatAllowsNoFindingExemptsAQuietRun(t *testing.T) {
	// the run answers "done": a contract that rejects it (in shadow mode, so only the findings check
	// can fail the job) does not exempt it, whatever its finding check allows
	for name, tc := range map[string]struct {
		check string
		want  store.State
	}{
		"min 0 but the answer needs a finding": {
			"{id: note, kind: finding, min: 0}\n  - {id: c, kind: consistency, rules: [{when: {answer_last_line: done}, require: {escalate: true}}]}",
			store.StateFailed},
		"min 0 and a second check wants one": {
			"{id: note, kind: finding, min: 0}\n  - {id: more, kind: finding, min: 1}", store.StateFailed},
		"min 0":            {"{id: note, kind: finding, min: 0}", store.StateDone},
		"max only":         {"{id: note, kind: finding, max: 1}", store.StateDone},
		"min 1":            {"{id: note, kind: finding, min: 1}", store.StateFailed},
		"count 1":          {"{id: note, kind: finding, count: 1}", store.StateFailed},
		"no finding check": {`{id: line, kind: answer_last_line, in: ["done"]}`, store.StateFailed},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := accept.Parse([]byte("agent_key: watcher\nmode: shadow\nchecks:\n  - " + tc.check + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			r := newRig(t, rigOptions{runner: runnertest.New(runnertest.Answer("done")), profiles: profileWith(findingsProfile),
				tweak: func(cfg *Config) {
					cfg.TreeRoot = root
					cfg.Acceptance = map[string]*accept.Contract{"watcher": c}
				}})
			r.submit("run-1", defaultProfile)
			r.tick()
			if j := r.job("run-1"); j.State != tc.want {
				t.Fatalf("job = %s %q, want %s", j.State, j.LocalFailedReason, tc.want)
			}
		})
	}
}
