// SPDX-License-Identifier: Apache-2.0

package main

import (
	"database/sql"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/config"
	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	agentrunner "github.com/homelab-next/homelab-next/orchestrator/internal/runner/agent"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// check refuses the setting on a profile that is not local_only or that the exec runner runs, and
// a keep_days below the activity store's retention.
func TestRunPackCheck_RefusesACloudProfileTheExecRunnerAndAShortKeepDays(t *testing.T) {
	agents := filepath.Join(t.TempDir(), "agents.yml")
	writeFile(t, agents, "store: /x\nretention_days: 45\n", 0o644)
	prof := func(key string, local, pack bool) *profile.Profile {
		p := &profile.Profile{AgentKey: key, LocalOnly: local}
		p.PromptContext.RunPack = pack
		return p
	}
	site := func(keep int, command ...string) *site {
		return &site{cfg: config.Config{
			Runner: config.Runner{Kind: config.RunnerKindProfile,
				Profiles: config.RunnerProfiles{Default: config.RunnerKindAgent, Exec: []string{"legacy"}}},
			RunPack: &config.RunPack{KeepDays: keep, Command: command},
		}}
	}
	for name, c := range map[string]struct {
		keep    int
		command []string
		profile *profile.Profile
		want    string // "" = no problem
	}{
		"as it should be":        {0, []string{"/bin/hnx"}, prof("triage", true, true), ""},
		"not local_only":         {0, []string{"/bin/hnx"}, prof("triage", false, true), "needs local_only"},
		"the exec runner":        {0, []string{"/bin/hnx"}, prof("legacy", true, true), "the agent runner runs"},
		"off, so nothing to say": {0, []string{"/bin/hnx"}, prof("legacy", false, false), ""},
		"under the default":      {13, []string{"/bin/hnx"}, prof("triage", true, true), "under the activity store's retention of 14"},
		"at the default":         {14, []string{"/bin/hnx"}, prof("triage", true, true), ""},
		"under the file's":       {44, []string{"/bin/hnx", "--agents", agents}, prof("triage", true, true), "retention of 45"},
		"the default 30 under":   {0, []string{"/bin/hnx", "--agents=" + agents}, prof("triage", true, true), "retention of 45"},
		"at the file's":          {45, []string{"/bin/hnx", "--agents", agents}, prof("triage", true, true), ""},
	} {
		t.Run(name, func(t *testing.T) {
			problems, _ := packProblems(site(c.keep, c.command...), []*profile.Profile{c.profile})
			switch {
			case c.want == "" && len(problems) != 0:
				t.Errorf("problems = %v", problems)
			case c.want != "" && (len(problems) != 1 || !strings.Contains(problems[0].Error(), c.want)):
				t.Errorf("problems = %v, want one naming %q", problems, c.want)
			}
		})
	}
}

// A profile with a memory index and no pack is noted, not refused: a pass of it would be.
func TestRunPackCheck_NotesAProfileThatMayBeGivenAPassAndHasNoPack(t *testing.T) {
	p := &profile.Profile{AgentKey: "reader", PromptContext: profile.PromptContext{MemoryIndex: &profile.MemoryIndex{}}}
	problems, notes := packProblems(&site{}, []*profile.Profile{p, {AgentKey: "plain"}})
	if len(problems) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "reader") || !strings.Contains(notes[0], "pack-off") {
		t.Fatalf("problems = %v, notes = %v", problems, notes)
	}
}

// packSite is unitSite with a run_pack block.
func packSite(t *testing.T) string {
	t.Helper()
	return unitSite(t, func(s string) string {
		return s + "\nrun_pack:\n  records_dir: /var/lib/hnx/run-records\n  user: hnx-memory\n  command: [/opt/hnx/bin/hnx, agent, run, pack]\n  report_command: [/opt/hnx/bin/hnx, agent, run, report, --state, /var/lib/hnx/memory/state.json, --index-dir, /var/lib/hnx/memory-index]\n"
	})
}

// With a run_pack block agent-units renders the pack unit and its line of the polkit rule.
func TestRunPackUnits_AreRenderedWithTheBlockAlone(t *testing.T) {
	for _, c := range []struct {
		cfg  string
		want bool
	}{{packSite(t), true}, {unitSite(t, nil), false}} {
		out := t.TempDir()
		code, stdout, errs := runCmd(t, "agent-units", "--config", c.cfg, "--out", out)
		if code != exitOK {
			t.Fatalf("agent-units = %d\n%s%s", code, stdout, errs)
		}
		rule, rerr := os.ReadFile(filepath.Join(out, agentrunner.RenderPolkitRule))
		if rerr != nil {
			t.Fatal(rerr)
		}
		for unit, named := range map[string]string{
			"hnx-run-pack@.service": "hnx-run-pack", "hnx-run-report@.service": "hnx-run-report", "hnx-run-retire.service": "hnx-run-retire",
		} {
			_, err := os.Stat(filepath.Join(out, "etc/systemd/system", unit))
			if (err == nil) != c.want || strings.Contains(string(rule), named) != c.want {
				t.Errorf("want %s rendered %v: %v\n%s", unit, c.want, err, rule)
			}
		}
	}
}

// A controller that starts removes the requests one that ended mid-build left, and nothing else.
func TestRunPackStart_SweepsLeftRequests(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "hnx-pack-requests")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale, other := filepath.Join(dir, strings.Repeat("a", 32)), filepath.Join(dir, "notes")
	writeFile(t, stale, "{}", 0o600)
	writeFile(t, other, "kept", 0o600)
	newPacks(config.Config{Runner: config.Runner{RunDirBase: base}, RunPack: &config.RunPack{RecordsDir: base, Command: []string{"/bin/true"}}}, t.Logf)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("the stale request is still there: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("the sweep took more than requests: %v", err)
	}
}

// While a controller serves, `report --pending` starts nothing of its units: it says so and ends
// with its own code. With no controller it does the work.
func TestRunReportCommand_DoesNothingBesideAServingController(t *testing.T) {
	cfg := packSite(t)
	st, err := store.Open(filepath.Join(filepath.Dir(cfg), "state", "controller.db")) // as serve holds it
	if err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCmd(t, "report", "--config", cfg, "--pending")
	if code != exitServing || !strings.Contains(errs, "the running controller does this by itself") || out != "" {
		t.Errorf("beside a controller = %d %q %q", code, out, errs)
	}
	st.Close()
	if code, out, errs = runCmd(t, "report", "--config", cfg, "--pending"); code != exitOK || !strings.Contains(out, "reports handled: 0") {
		t.Errorf("alone = %d %q %q", code, out, errs)
	}
}

// The serving controller catches up by itself while it runs: a run that becomes finished without
// an executor gets its report looked at.
func TestRunReportServe_CatchesUpWhileItRuns(t *testing.T) {
	old := reportCatchUpEvery
	reportCatchUpEvery = 10 * time.Millisecond
	t.Cleanup(func() { reportCatchUpEvery = old })
	records := t.TempDir()
	key := filepath.Join(t.TempDir(), "key")
	writeFile(t, key, "a-key-of-the-test\n", 0o600)
	cfg, dir := siteConfig(t, func(s string) string {
		s = replace("runner:\n  kind: exec\n  exec: {argv: [/bin/true]}\n", "runner:\n  kind: agent\n  agent:\n    launcher: development\n    unisolated: true\n"+
			"    body: [/bin/true]\n    gateway_key_file: "+key+"\n    gateway_url: 'http://"+loopback+":4000'\n")(s)
		s = replace("home: home-a", "home: main-reasoner")(s)
		return s + "\nrun_pack:\n  records_dir: " + records + "\n  user: hnx-memory\n  command: [/bin/false, agent, run, pack]\n" +
			"  report_command: [/bin/false, agent, run, report, --state, /nonexistent/state.json, --index-dir, /nonexistent/index]\n"
	})
	path := filepath.Join(dir, "state", "controller.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	const id = "0123456789abcdef0123456789abcdef"
	if err := st.CreateJob(&store.Job{RunID: id, AgentKey: "collector", State: store.StateQueued, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE jobs SET state = 'failed'`); err != nil {
		t.Fatal(err)
	}
	base, _, _, _, _ := serveSite(t, cfg)
	if code := get(t, base+"/jobs", "token-one"); code != http.StatusOK {
		t.Fatalf("serve is not up: %d", code)
	}
	// after the start's catching up: a finished run with a pack and no executor, its record gone
	if _, err := db.Exec(`UPDATE jobs SET pack_id = 'sha256:1'`); err != nil {
		t.Fatal(err)
	}
	var class sql.NullString
	for end := time.Now().Add(20 * time.Second); class.String != "no-record" && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if err := db.QueryRow(`SELECT report_class FROM jobs`).Scan(&class); err != nil {
			t.Fatal(err)
		}
	}
	if class.String != "no-record" {
		t.Fatalf("report_class = %q", class.String)
	}
}
