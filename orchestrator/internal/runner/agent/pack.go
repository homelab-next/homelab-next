// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runpack"
)

// The run pack's helper unit (ADR-0068 decision 2): one template for every profile, its instance
// name the run id. The controller may only start and stop instances.

// PackUnitPrefix names the template hnx-run-pack@.service.
const PackUnitPrefix = "hnx-run-pack"

// PackRequestDir is where the controller puts each request, under the unit launcher's input root:
// no run id names it, so the sweep of runs leaves it.
func PackRequestDir(inputRoot string) string { return filepath.Join(inputRoot, "pack") }

// PackUnitName is a run's helper unit.
func PackUnitName(runID string) string { return PackUnitPrefix + "@" + runID + ".service" }

// The report and retention units (ADR-0068 decisions 7 and 10): the pack unit's user, hardening
// and polkit form.
const (
	ReportUnitPrefix = "hnx-run-report"
	RetireUnitName   = "hnx-run-retire.service"
)

// ReportDir holds each run's folder of copies, under the unit launcher's input root.
func ReportDir(inputRoot string) string { return filepath.Join(inputRoot, "report") }

// ReportUnitName is a run's report unit.
func ReportUnitName(runID string) string { return ReportUnitPrefix + "@" + runID + ".service" }

// PackUnit is what the pack unit's template fixes at deploy.
type PackUnit struct {
	// User is the platform's memory user.
	User string
	// Command is the helper's argv; RecordsDir and the request are appended.
	Command []string
	// RecordsDir is the one directory the helper writes.
	RecordsDir string
	// Limit is TimeoutStartSec=, so a unit ends even when its controller has.
	Limit time.Duration

	// ReportCommand is the report helper's argv and RetireCommand the retention's; the records
	// directory, KeepDays and a run's files are appended. ReportLimit bounds one call of either.
	ReportCommand, RetireCommand []string
	KeepDays                     int
	ReportLimit                  time.Duration
}

// helperUnit is what one of the three helper units has of its own.
type helperUnit struct {
	comment     []string
	description string
	// argv is the command's part from the configuration, appended the part fixed here.
	argv     []string
	appended string
	limit    time.Duration
	// success is one more exit status that is a success; 0 for none.
	success    int
	credential string
	// write are the directories the unit may write.
	write []string
}

// helperWrites are the ReadWritePaths of a helper that writes records and reads or writes memory:
// the state is read under a lock file beside it, which a read opens for writing.
func helperWrites(records string, argv []string, options ...string) []string {
	out := []string{records}
	for _, o := range options {
		path := runpack.Option(argv, o)
		if o == "--state" {
			if !plainUnitPath(path) {
				continue
			}
			path = filepath.Dir(path)
		} else if !plainUnitPath(path) {
			continue
		}
		out = append(out, "-"+path)
	}
	return out
}

// renderPackTemplate is hnx-run-pack@.service: a run unit's hardening, no network, no credential
// but the request.
func renderPackTemplate(cfg RenderConfig) ([]byte, error) {
	p := cfg.Pack
	return renderHelperUnit(cfg, helperUnit{
		comment: []string{
			"# The helper that builds one run's pack (ADR-0068); the instance name is the run id. The",
			"# controller may only start and stop instances (the polkit rule).",
		},
		description: "Run pack %i", argv: p.Command,
		appended: `"--records" ` + execQuote(p.RecordsDir) + ` "%d/request"`,
		limit:    p.Limit, success: runpack.ExitFailedResult,
		credential: "# the request: the controller's 0600 file, copied by the service manager\n" +
			"LoadCredential=request:" + PackRequestDir(cfg.InputRoot) + "/%i",
		write: helperWrites(p.RecordsDir, p.Command, "--state"),
	})
}

// renderReportTemplate is hnx-run-report@.service. Its credentials are the files of the run's
// folder, run_request, run_answer and, when the runtime left a report file, run_report.
func renderReportTemplate(cfg RenderConfig) ([]byte, error) {
	p := cfg.Pack
	return renderHelperUnit(cfg, helperUnit{
		comment: []string{
			"# The helper that checks one finished run's report and applies it to memory (ADR-0068);",
			"# the instance name is the run id. The controller may only start and stop instances.",
		},
		description: "Run report %i", argv: p.ReportCommand,
		appended: fmt.Sprintf(`"--records" %s "--keep-days" "%d" "%%i" "--request" "%%d/run_%s" "--answer" "%%d/run_%s" "--report-file" "%%d/run_%s"`,
			execQuote(p.RecordsDir), p.KeepDays, runpack.ReportRequestFile, runpack.ReportAnswerFile, runpack.ReportCopyFile),
		limit: p.ReportLimit,
		credential: "# the controller's 0600 copies of the run's state, answer and report file\n" +
			"LoadCredential=run:" + ReportDir(cfg.InputRoot) + "/%i",
		write: helperWrites(p.RecordsDir, p.ReportCommand, "--state", "--index-dir"),
	})
}

// renderRetireUnit is hnx-run-retire.service: it writes the run records and nothing else.
func renderRetireUnit(cfg RenderConfig) ([]byte, error) {
	p := cfg.Pack
	return renderHelperUnit(cfg, helperUnit{
		comment: []string{
			"# Removes run records past their retention (ADR-0068); the controller starts it once a",
			"# day and may only start and stop it.",
		},
		description: "Run records retention", argv: p.RetireCommand,
		appended: fmt.Sprintf(`"--records" %s "--keep-days" "%d"`, execQuote(p.RecordsDir), p.KeepDays),
		limit:    p.ReportLimit, write: []string{p.RecordsDir},
	})
}

func renderHelperUnit(cfg RenderConfig, u helperUnit) ([]byte, error) {
	p := cfg.Pack
	if !userRe.MatchString(p.User) || p.User == "root" || p.User == cfg.ControllerUser || strings.HasPrefix(p.User, UnitPrefix) {
		return nil, fmt.Errorf("agent-units: the pack unit's user %q must be a name, never root, the controller's user or an agent's", p.User)
	}
	if len(u.argv) == 0 || !filepath.IsAbs(u.argv[0]) || !filepath.IsAbs(p.RecordsDir) || u.limit < time.Second {
		return nil, errors.New("agent-units: a helper unit needs an absolute command, a records directory and a time limit")
	}
	argv := make([]string, 0, len(u.argv)+1)
	for _, a := range u.argv {
		if strings.ContainsAny(a, "\x00\n\r") {
			return nil, errors.New("agent-units: a helper command argument holds a NUL or a line break")
		}
		argv = append(argv, execQuote(a))
	}
	argv = append(argv, u.appended)
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# Rendered by `controller agent-units` (hnx gen agent-units); never edit: re-render.")
	for _, line := range u.comment {
		w("%s", line)
	}
	w("[Unit]")
	w("Description=%s", u.description)
	w("CollectMode=inactive-or-failed")
	w("")
	w("[Service]")
	w("Type=oneshot")
	w("User=%s", p.User)
	w("# No group of the controller's: the helper reads what this user and its own groups read, and")
	w("# what the host leaves world-readable. The records get the controller's group from their")
	w("# directory's setgid bit.")
	w("ExecStart=%s", strings.Join(argv, " "))
	if u.success != 0 {
		w("# %d: the helper wrote why it built no pack", u.success)
		w("SuccessExitStatus=%d", u.success)
	}
	w("TimeoutStartSec=%d", int(u.limit.Round(time.Second).Seconds()))
	w("UMask=0027")
	w("Environment=%s %s", envQuote("PATH", "/usr/local/bin:/usr/bin:/bin"), envQuote("LANG", "C.UTF-8"))
	if u.credential != "" {
		w("%s", u.credential)
	}
	for _, path := range u.write {
		w("ReadWritePaths=%s", path)
	}
	w("PrivateTmp=yes")
	w("PrivatePIDs=yes")
	w("ProtectProc=invisible")
	w("ProtectSystem=strict")
	w("ProtectHome=yes")
	w("PrivateDevices=yes")
	w("ProtectKernelTunables=yes")
	w("ProtectKernelModules=yes")
	w("ProtectKernelLogs=yes")
	w("ProtectControlGroups=yes")
	w("ProtectClock=yes")
	w("ProtectHostname=yes")
	w("NoNewPrivileges=yes")
	w("CapabilityBoundingSet=")
	w("AmbientCapabilities=")
	w("RestrictSUIDSGID=yes")
	w("RestrictRealtime=yes")
	w("RestrictNamespaces=yes")
	w("LockPersonality=yes")
	w("RestrictAddressFamilies=AF_UNIX")
	w("SystemCallArchitectures=native")
	w("SystemCallFilter=@system-service")
	w("SystemCallFilter=~@privileged @resources @mount")
	w("SystemCallErrorNumber=EPERM")
	w("IPAddressDeny=any")
	w("MemoryMax=%s", cfg.MemoryMax)
	w("MemorySwapMax=0")
	w("TasksMax=%d", cfg.TasksMax)
	w("CPUQuota=%s", cfg.CPUQuota)
	w("KillMode=control-group")
	w("TimeoutStopSec=10")
	w("Restart=no")
	return []byte(b.String()), nil
}

func plainUnitPath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && filepath.Dir(p) != "/" && !strings.ContainsAny(p, " %$\"'\\\n\r\t\x00")
}

// PackUnits starts the pack's helper unit through the service manager: Launch is a
// runpack.Launch.
type PackUnits struct {
	mu  sync.Mutex
	bus unitManager
}

func (p *PackUnits) manager() (unitManager, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bus == nil {
		b, err := dialSystemd()
		if err != nil {
			return nil, err
		}
		p.bus = b
	}
	return p.bus, nil
}

// Launch starts runID's helper unit and waits for its end, or stops it when ctx ends. The request
// is the file the unit's LoadCredential= names, which the caller has written.
func (p *PackUnits) Launch(ctx context.Context, runID, _ string) (int, error) {
	return p.run(ctx, PackUnitName(runID))
}

// Report is a runpack.ReportLaunch: the unit's LoadCredential= names the folder the caller wrote.
func (p *PackUnits) Report(ctx context.Context, runID, _ string) (int, error) {
	return p.run(ctx, ReportUnitName(runID))
}

// Retire runs the retention unit once.
func (p *PackUnits) Retire(ctx context.Context) (int, error) { return p.run(ctx, RetireUnitName) }

// run starts unit and waits for its end, or stops it when ctx ends.
func (p *PackUnits) run(ctx context.Context, unit string) (int, error) {
	m, err := p.manager()
	if err != nil {
		return 0, err
	}
	stop := func() {
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = m.Stop(sctx, unit)
	}
	// a unit of this name left from before would be joined by the start: it is stopped first
	if err := m.Stop(ctx, unit); err != nil {
		return 0, fmt.Errorf("the service manager did not stop an earlier %s: %w", unit, err)
	}
	var ended <-chan unitEnd
	for {
		// watched anew for each start, so an end of the unit just stopped is not this one's
		ch, unwatch, err := m.Watch(unit)
		if err != nil {
			return 0, fmt.Errorf("watch %s: %w", unit, err)
		}
		err = m.Start(ctx, unit)
		if err == nil {
			defer unwatch()
			ended = ch
			break
		}
		unwatch()
		if ctx.Err() != nil {
			go stop() // the start may have reached the service manager
		}
		if ctx.Err() != nil || !stopping(err) {
			return 0, fmt.Errorf("the service manager did not start %s: %w", unit, err)
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	select {
	case <-ctx.Done():
		go stop() // nothing waits for it
		return 0, ctx.Err()
	case ue, seen := <-ended:
		switch {
		case !seen:
			return 0, fmt.Errorf("how %s ended was not seen", unit)
		case ue.Result == "timeout":
			return 0, runpack.ErrTimeout
		case ue.Result != "success" || ue.Code != cldExited:
			return 0, fmt.Errorf("%s ended %q, status %d", unit, ue.Result, ue.Status)
		}
		return int(ue.Status), nil
	}
}

// stopping: the start was refused because the unit's stop is still under way.
func stopping(err error) bool {
	var de dbus.Error
	return errors.As(err, &de) && de.Name == "org.freedesktop.systemd1.TransactionIsDestructive"
}
