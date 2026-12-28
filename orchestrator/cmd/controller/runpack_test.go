// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/config"
	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	agentrunner "github.com/homelab-next/homelab-next/orchestrator/internal/runner/agent"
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

// packSite is unitSite with a run_pack block.
func packSite(t *testing.T) string {
	t.Helper()
	return unitSite(t, func(s string) string {
		return s + "\nrun_pack:\n  records_dir: /var/lib/hnx/run-records\n  user: hnx-memory\n  command: [/opt/hnx/bin/hnx, agent, run, pack]\n"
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
		_, err := os.Stat(filepath.Join(out, "etc/systemd/system/hnx-run-pack@.service"))
		rule, rerr := os.ReadFile(filepath.Join(out, agentrunner.RenderPolkitRule))
		if (err == nil) != c.want || rerr != nil || strings.Contains(string(rule), "hnx-run-pack") != c.want {
			t.Errorf("want the pack rendered %v: %v\n%s", c.want, err, rule)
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
