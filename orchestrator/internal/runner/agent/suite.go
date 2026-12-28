// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"fmt"
	"net/netip"
)

// The agent-runner suite's entries into the unit launcher (conformance/fakes/agent_runner_unit.py,
// through ./unitdriver): the suite plays the deploy, so it renders one profile's template and the
// polkit rule with grants of its own, and it builds the defective launchers its mutants name.

// RenderTemplate is one profile's unit template, pinned to the grants file whose sha256 is
// grantsPin, exactly as RenderUnits renders it; serverAddrs are the declared addresses of the
// network servers that grants file holds (RenderUnits reads them from the profile's servers).
func RenderTemplate(cfg RenderConfig, slug, grantsPin string, serverAddrs []netip.Addr) ([]byte, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	if !slugRe.MatchString(slug) || len(UserOf(slug)) > MaxUserName {
		return nil, fmt.Errorf("agent-units: profile %q: not a slug that fits a user name", slug)
	}
	return renderTemplate(cfg, slug, grantsPin, serverAddrs)
}

// RenderPolkit is the polkit rule RenderUnits renders for these profiles.
func RenderPolkit(controllerUser string, slugs []string) []byte {
	return renderPolkit(controllerUser, slugs, false)
}

// SuiteMutant makes cfg one of the suite's defective unit launchers: "keeps-inputs" leaves a run's
// inputs after it (per-run-credential must fail on it).
func SuiteMutant(cfg *Config, name string) error {
	switch name {
	case "":
	case "keeps-inputs":
		cfg.keepInputs = true
	default:
		return fmt.Errorf("no unit launcher mutant %q", name)
	}
	return nil
}

// SuiteOnStart has cfg's runner call fn once a run's unit has started, after it read the gateway's
// drop count: the suite's driver tells its caller then, so a fault the suite injects after start
// happens during the run, as it does under the development launcher.
func SuiteOnStart(cfg *Config, fn func()) { cfg.onStart = fn }
