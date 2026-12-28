// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/pathin"
)

// The run_pack block's defaults (ADR-0068 decisions 10 and 12) and the largest time limit.
const (
	DefaultPackTimeoutS = 20
	DefaultKeepDays     = 30
	maxPackTimeoutS     = 600
	maxKeepDays         = 3650
)

// RunPack is the run_pack block: where the run records are, the helper that writes them and how
// long it may take.
type RunPack struct {
	// RecordsDir holds one folder per run, which the helper writes and the controller reads.
	RecordsDir string `yaml:"records_dir"`
	// PackTimeoutS bounds one build (default 20); KeepDays is how long a run's folder is kept
	// (default 30).
	PackTimeoutS int `yaml:"pack_timeout_s"`
	KeepDays     int `yaml:"keep_days"`
	// Command is the helper's fixed argv, as `hnx agent run pack` with the files it reads; the
	// records directory and the request are appended. The unit launcher's pack unit runs it, and
	// the development launcher runs it itself.
	Command []string `yaml:"command"`
	// User is the platform's memory user the pack unit runs as. The unit launcher's only.
	User string `yaml:"user"`
}

// Limit is one build's time limit.
func (r RunPack) Limit() time.Duration {
	if r.PackTimeoutS == 0 {
		return DefaultPackTimeoutS * time.Second
	}
	return time.Duration(r.PackTimeoutS) * time.Second
}

// Keep is keep_days with its default.
func (r RunPack) Keep() int {
	if r.KeepDays == 0 {
		return DefaultKeepDays
	}
	return r.KeepDays
}

var packUserRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// plainPath is a path a unit file takes as it is.
func plainPath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" && !strings.ContainsAny(p, " %$\"'\\\n\r\t\x00")
}

func (c Config) checkRunPack() error {
	r := c.RunPack
	if r == nil {
		return nil
	}
	if !c.Runner.UsesAgent() {
		return errors.New("run_pack needs runner.kind agent or profile: no other runner's run has a pack")
	}
	if !plainPath(r.RecordsDir) {
		return fmt.Errorf("run_pack.records_dir %q must be an absolute, clean and plain path", r.RecordsDir)
	}
	if r.PackTimeoutS < 0 || r.PackTimeoutS > maxPackTimeoutS {
		return fmt.Errorf("run_pack.pack_timeout_s %d: want 1 to %d", r.PackTimeoutS, maxPackTimeoutS)
	}
	if r.KeepDays < 0 || r.KeepDays > maxKeepDays {
		return fmt.Errorf("run_pack.keep_days %d: want 1 to %d", r.KeepDays, maxKeepDays)
	}
	if len(r.Command) == 0 || !filepath.IsAbs(r.Command[0]) {
		return errors.New("run_pack.command must start with an absolute program")
	}
	for _, a := range r.Command {
		if strings.ContainsAny(a, "\x00\n\r") {
			return errors.New("run_pack.command: an argument holds a NUL or a line break")
		}
		if a == "--records" || strings.HasPrefix(a, "--records=") {
			return errors.New("run_pack.command names --records: the controller appends records_dir")
		}
	}
	if c.Runner.Agent.Launcher != "unit" {
		return nil
	}
	u := c.Runner.Agent.Unit.WithDefaults()
	switch {
	case !packUserRe.MatchString(r.User) || r.User == "root" || r.User == u.ControllerUser:
		return fmt.Errorf("run_pack.user %q: want the platform's memory user, a user name, never root or the controller's", r.User)
	case pathin.Under(r.RecordsDir, u.OutputRoot):
		return errors.New("run_pack.records_dir lies under the agent output root: no agent's user may see it")
	}
	return nil
}
