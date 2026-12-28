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
}

// renderPackTemplate is hnx-run-pack@.service: a run unit's hardening, no network, no credential
// but the request.
func renderPackTemplate(cfg RenderConfig) ([]byte, error) {
	p := cfg.Pack
	if !userRe.MatchString(p.User) || p.User == "root" || p.User == cfg.ControllerUser || strings.HasPrefix(p.User, UnitPrefix) {
		return nil, fmt.Errorf("agent-units: the pack unit's user %q must be a name, never root, the controller's user or an agent's", p.User)
	}
	if len(p.Command) == 0 || !filepath.IsAbs(p.Command[0]) || !filepath.IsAbs(p.RecordsDir) || p.Limit < time.Second {
		return nil, errors.New("agent-units: the pack unit needs an absolute command, a records directory and a time limit")
	}
	argv := make([]string, 0, len(p.Command)+3)
	for _, a := range p.Command {
		if strings.ContainsAny(a, "\x00\n\r") {
			return nil, errors.New("agent-units: a pack command argument holds a NUL or a line break")
		}
		argv = append(argv, execQuote(a))
	}
	argv = append(argv, `"--records"`, execQuote(p.RecordsDir), `"%d/request"`)
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# Rendered by `controller agent-units` (hnx gen agent-units); never edit: re-render.")
	w("# The helper that builds one run's pack (ADR-0068); the instance name is the run id. The")
	w("# controller may only start and stop instances (the polkit rule).")
	w("[Unit]")
	w("Description=Run pack %%i")
	w("CollectMode=inactive-or-failed")
	w("")
	w("[Service]")
	w("Type=oneshot")
	w("User=%s", p.User)
	w("# No group of the controller's: the helper reads what this user and its own groups read, and")
	w("# what the host leaves world-readable. The records get the controller's group from their")
	w("# directory's setgid bit.")
	w("ExecStart=%s", strings.Join(argv, " "))
	w("# 3: the helper wrote why it built no pack")
	w("SuccessExitStatus=%d", runpack.ExitFailedResult)
	w("TimeoutStartSec=%d", int(p.Limit.Round(time.Second).Seconds()))
	w("UMask=0027")
	w("Environment=%s %s", envQuote("PATH", "/usr/local/bin:/usr/bin:/bin"), envQuote("LANG", "C.UTF-8"))
	w("# the request: the controller's 0600 file, copied by the service manager")
	w("LoadCredential=request:%s/%%i", PackRequestDir(cfg.InputRoot))
	w("ReadWritePaths=%s", p.RecordsDir)
	// the memory state is read under a lock file beside it, which a read opens for writing
	if state := runpack.Option(p.Command, "--state"); plainUnitPath(state) {
		w("ReadWritePaths=-%s", filepath.Dir(state))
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
	m, err := p.manager()
	if err != nil {
		return 0, err
	}
	unit := PackUnitName(runID)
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
