// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/config"
	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	agentrunner "github.com/homelab-next/homelab-next/orchestrator/internal/runner/agent"
)

// systemdVersion reads the host's service manager version (a seam for the tests).
var systemdVersion = agentrunner.SystemdVersion

// unitLauncherProblems are the unit launcher's rules for a site and its host (ADR-0051 decision 7,
// operator decision 6): every profile's user (hnx-agent-<slug>) fits a user name, and the host's
// service manager has PrivatePIDs= (systemd 257 or later). An older one would start the
// template without its PID namespace, ignoring the directive with a warning, so check and serve
// refuse it instead. hostChecks false skips the host (a render on another machine). Under
// runner.kind profile only the agent runner's profiles are held to the user-name rule: a profile
// the exec runner runs has no agent user.
func unitLauncherProblems(cfg config.Config, profiles []*profile.Profile, hostChecks bool) []error {
	if !cfg.Runner.UsesAgent() || cfg.Runner.Agent.Launcher != agentrunner.LauncherUnit {
		return nil
	}
	var out []error
	for _, p := range agentProfiles(cfg, profiles) {
		if n := len(agentrunner.UserOf(p.AgentKey)); n > agentrunner.MaxUserName {
			out = append(out, fmt.Errorf("profile %s: under the unit launcher it runs as %s, %d characters; a user name is at most %d", p.AgentKey, agentrunner.UserOf(p.AgentKey), n, agentrunner.MaxUserName))
		}
	}
	if !hostChecks {
		return out
	}
	v, err := systemdVersion()
	switch {
	case err != nil:
		out = append(out, fmt.Errorf("runner.agent.launcher unit: cannot read the service manager's version over the system bus: %v", err))
	case v < agentrunner.MinSystemd:
		out = append(out, fmt.Errorf("runner.agent.launcher unit: this host runs systemd %d; the unit launcher needs %d or later (PrivatePIDs=), and refuses to start sessions without their PID namespace", v, agentrunner.MinSystemd))
	}
	return out
}

// sweepRuns clears the runs a previous controller left (a crash, a kill) before the pool admits a
// job: the unit launcher stops each leftover run's unit and removes its directories.
func sweepRuns(r runner.Runner, logf func(string, ...any)) error {
	sw, ok := r.(interface{ Sweep(context.Context) []error })
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	problems := sw.Sweep(ctx)
	for _, p := range problems {
		logf("controller: clear the runs a previous controller left: %v", p)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d run(s) a previous controller left could not be cleared", len(problems))
	}
	return nil
}
