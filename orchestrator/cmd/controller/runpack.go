// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"

	"go.yaml.in/yaml/v3"

	"github.com/homelab-next/homelab-next/orchestrator/internal/config"
	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/queue"
	agentrunner "github.com/homelab-next/homelab-next/orchestrator/internal/runner/agent"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runpack"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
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
			// a memory index is what consolidation maintains: such a profile may be given a pass
			if p.PromptContext.MemoryIndex != nil {
				notes = append(notes, "profile "+p.AgentKey+" has a memory index and no prompt_context.run_pack: a memory pass of it would be refused (pack-off)")
			}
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

// newReporting is what handles a finished run's report (ADR-0068), nil without a run_pack block.
func newReporting(cfg config.Config, st queue.ReportStore, logf func(string, ...any)) *queue.Reporting {
	r := cfg.RunPack
	if r == nil {
		return nil
	}
	h := &runpack.Reporter{RecordsDir: r.RecordsDir, Limit: r.ReportLimit(), Logf: logf}
	if cfg.Runner.Agent.Launcher == agentrunner.LauncherUnit {
		h.Dir = agentrunner.ReportDir(cfg.Runner.Agent.Unit.WithDefaults().InputRoot)
		units := &agentrunner.PackUnits{}
		h.Launch, h.Retire = units.Report, units.Retire
	} else {
		base := cfg.Runner.RunDirBase
		if base == "" {
			base = os.TempDir()
		}
		h.Dir = filepath.Join(base, "hnx-report-requests")
		env := profile.FactsCommand{}.Environ(os.Environ())
		h.Launch = runpack.ReportCommand(r.ReportCommand, r.RecordsDir, r.Keep(), env)
		h.Retire = runpack.RetireCommand(r.RetireCommand(), r.RecordsDir, r.Keep(), env)
	}
	return queue.NewReporting(st, h, logf)
}

// report is `controller report --config FILE --pending`: the finished runs with a pack and no
// report outcome, or a failed one, get their report handled, at most queue.ReportCatchUp a call.
// The serving controller does the same itself, at its start and hourly; while it runs it holds the
// database's lock and this command does nothing (exit 4), so never a second starter of its units.
func report(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("controller report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "the controller's configuration (required)")
	pending := fs.Bool("pending", false, "handle the reports that have no outcome (required)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || !*pending {
		fmt.Fprintln(stderr, "usage: controller report --config FILE --pending")
		return exitUsage
	}
	s, problems := loadSite(*cfgPath)
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(stderr, "controller report:", oneLine(p.Error()))
		}
		return exitProblem
	}
	if s.cfg.RunPack == nil || s.cfg.DBPath == "" {
		fmt.Fprintln(stderr, "controller report: the configuration has no run_pack block or no db_path")
		return exitProblem
	}
	path := s.path(s.cfg.DBPath)
	// never migrates: that is serve's, behind its backup
	if waiting, err := store.PendingMigrations(path); err != nil || len(waiting) > 0 {
		fmt.Fprintln(stderr, "controller report: the database is not at this release's schema: start the controller first")
		return exitProblem
	}
	st, err := store.Open(path)
	if errors.Is(err, store.ErrInstanceLocked) {
		fmt.Fprintln(stderr, "controller report: the running controller does this by itself; nothing was done.")
		return exitServing
	}
	if err != nil {
		fmt.Fprintln(stderr, "controller report:", oneLine(err.Error()))
		return exitProblem
	}
	defer st.Close()
	lg := log.New(stderr, "", log.LstdFlags|log.LUTC)
	reports := newReporting(s.cfg, st, lg.Printf)
	n, err := reports.CatchUp()
	reports.Wait()
	if err != nil {
		fmt.Fprintln(stderr, "controller report:", oneLine(err.Error()))
		return exitProblem
	}
	failed := 0
	for k, c := range reports.Counters().Reports {
		if k.State == runpack.ReportError {
			failed += c
		}
	}
	fmt.Fprintf(stdout, "reports handled: %d, of them failed: %d\n", n, failed)
	if failed > 0 {
		return exitProblem
	}
	return exitOK
}

// packKeepDays is run_pack.keep_days, 0 without the block.
func packKeepDays(cfg config.Config) int {
	if cfg.RunPack == nil {
		return 0
	}
	return cfg.RunPack.Keep()
}

// newPacks builds the scheduler's pack builder, nil without a run_pack block, and says which
// agents' runs may have one.
func newPacks(cfg config.Config, logf func(string, ...any)) (queue.PackBuilder, func(string) bool) {
	r := cfg.RunPack
	if r == nil {
		return nil, nil
	}
	b := &runpack.Builder{RecordsDir: r.RecordsDir, Limit: r.Limit(), Logf: logf,
		WithPack: cfg.Runner.Agent.ContractVersion == agentrunner.SpecVersionPack}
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
