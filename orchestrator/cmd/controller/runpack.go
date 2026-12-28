// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"go.yaml.in/yaml/v3"

	"github.com/homelab-next/homelab-next/orchestrator/internal/config"
	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/queue"
	agentrunner "github.com/homelab-next/homelab-next/orchestrator/internal/runner/agent"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runpack"
)

// activityRetentionDays is how long the activity store keeps detail records when its settings do
// not say (homelabnext.agent.consolidate).
const activityRetentionDays = 14

// packProblems are prompt_context.run_pack's rules (ADR-0068 decisions 1 and 10): a pack is red,
// so only a local_only profile the agent runner runs may set it; and a run's folder is kept no
// shorter than the activity store keeps records, so a pass never finds records without a pack.
func packProblems(s *site, profiles []*profile.Profile) (problems []error, notes []string) {
	agents := agentProfiles(s.cfg, profiles)
	for _, p := range profiles {
		if !p.PromptContext.RunPack {
			continue
		}
		if !p.LocalOnly {
			problems = append(problems, fmt.Errorf("profile %s: prompt_context.run_pack needs local_only: a run pack is red and has no business on the cloud leg", p.AgentKey))
		}
		if !slices.ContainsFunc(agents, func(a *profile.Profile) bool { return a.AgentKey == p.AgentKey }) {
			problems = append(problems, fmt.Errorf("profile %s: prompt_context.run_pack is for a profile the agent runner runs", p.AgentKey))
		}
		if s.cfg.RunPack == nil {
			notes = append(notes, "profile "+p.AgentKey+" sets prompt_context.run_pack and the configuration has no run_pack block: its runs get no pack")
		}
	}
	r := s.cfg.RunPack
	if r == nil {
		return problems, notes
	}
	floor := activityRetentionDays
	if file := runpack.Option(r.Command, "--agents"); file != "" {
		var doc struct {
			Days int `yaml:"retention_days"`
		}
		data, err := os.ReadFile(s.path(file))
		if err == nil {
			err = yaml.Unmarshal(data, &doc)
		}
		switch {
		case err != nil:
			// the file is the memory user's: one the controller cannot read stops nothing
			notes = append(notes, fmt.Sprintf("run_pack.keep_days is held to %d days: the agents config of run_pack.command cannot be read", floor))
		case doc.Days > 0:
			floor = doc.Days
		}
	}
	if r.Keep() < floor {
		problems = append(problems, fmt.Errorf("run_pack.keep_days %d is under the activity store's retention of %d days", r.Keep(), floor))
	}
	return problems, notes
}

// newPacks builds the scheduler's pack builder, nil without a run_pack block, and says which
// agents' runs may have one.
func newPacks(cfg config.Config, logf func(string, ...any)) (queue.PackBuilder, func(string) bool) {
	r := cfg.RunPack
	if r == nil {
		return nil, nil
	}
	b := &runpack.Builder{RecordsDir: r.RecordsDir, Limit: r.Limit(), Logf: logf}
	if cfg.Runner.Agent.Launcher == agentrunner.LauncherUnit {
		b.RequestDir = agentrunner.PackRequestDir(cfg.Runner.Agent.Unit.WithDefaults().InputRoot)
		b.Launch = (&agentrunner.PackUnits{}).Launch
	} else {
		base := cfg.Runner.RunDirBase
		if base == "" {
			base = os.TempDir()
		}
		b.RequestDir = filepath.Join(base, "hnx-pack-requests")
		b.Launch = runpack.Command(r.Command, r.RecordsDir, profile.FactsCommand{}.Environ(os.Environ()))
	}
	b.Sweep() // what a controller that ended mid-build left
	return b, func(agentKey string) bool {
		kind, ok := cfg.Runner.RunnerOf(agentKey)
		return ok && kind == config.RunnerKindAgent
	}
}
