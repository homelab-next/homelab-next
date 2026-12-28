// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/pathin"
)

// The run_pack block's defaults (ADR-0068 decisions 10 and 12) and the largest time limit.
const (
	DefaultPackTimeoutS   = 20
	DefaultKeepDays       = 30
	maxPackTimeoutS       = 600
	DefaultReportTimeoutS = 30
	maxKeepDays           = 3650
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
	// ReportCommand is the report helper's fixed argv, as `hnx agent run report` with the files
	// it reads; the records directory, the retention and the run's own inputs are appended. The
	// retention command is the same program's `agent run retire`. ReportTimeoutS bounds one call
	// of either (default 30).
	ReportCommand  []string `yaml:"report_command"`
	ReportTimeoutS int      `yaml:"report_timeout_s"`
}

// ReportLimit is one report's time limit.
func (r RunPack) ReportLimit() time.Duration {
	if r.ReportTimeoutS == 0 {
		return DefaultReportTimeoutS * time.Second
	}
	return time.Duration(r.ReportTimeoutS) * time.Second
}

// RetireCommand is the retention command's argv: ReportCommand up to its `run report`, then
// retire; nil when ReportCommand has none.
func (r RunPack) RetireCommand() []string {
	for i := 1; i < len(r.ReportCommand); i++ {
		if r.ReportCommand[i-1] == "run" && r.ReportCommand[i] == "report" {
			return append(slices.Clone(r.ReportCommand[:i]), "retire")
		}
	}
	return nil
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

// checkHelper holds a helper's argv to an absolute program and plain arguments, none of them one
// the controller appends itself.
func checkHelper(name string, argv []string, appended ...string) error {
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		return fmt.Errorf("%s must start with an absolute program", name)
	}
	for _, a := range argv {
		if strings.ContainsAny(a, "\x00\n\r") {
			return fmt.Errorf("%s: an argument holds a NUL or a line break", name)
		}
		flag, _, _ := strings.Cut(a, "=")
		if slices.Contains(appended, flag) {
			return fmt.Errorf("%s names %s: the controller appends it", name, flag)
		}
	}
	return nil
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
	if err := checkHelper("run_pack.command", r.Command, "--records"); err != nil {
		return err
	}
	if err := checkHelper("run_pack.report_command", r.ReportCommand, "--records", "--keep-days", "--request", "--answer", "--report-file"); err != nil {
		return err
	}
	if r.RetireCommand() == nil {
		return errors.New("run_pack.report_command must be an `agent run report` command: its arguments hold run, then report")
	}
	if r.ReportTimeoutS < 0 || r.ReportTimeoutS > maxPackTimeoutS {
		return fmt.Errorf("run_pack.report_timeout_s %d: want 1 to %d", r.ReportTimeoutS, maxPackTimeoutS)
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
