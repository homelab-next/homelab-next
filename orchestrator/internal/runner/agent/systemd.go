// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/godbus/dbus/v5"

	"github.com/homelab-next/homelab-next/orchestrator/internal/pathin"
)

// The service manager's D-Bus names (org.freedesktop.systemd1(5)).
const (
	sdDest        = "org.freedesktop.systemd1"
	sdPath        = dbus.ObjectPath("/org/freedesktop/systemd1")
	sdManager     = "org.freedesktop.systemd1.Manager"
	sdUnit        = "org.freedesktop.systemd1.Unit"
	sdService     = "org.freedesktop.systemd1.Service"
	dbusProps     = "org.freedesktop.DBus.Properties"
	errNoSuchUnit = "org.freedesktop.systemd1.NoSuchUnit"
)

// MinSystemd is the oldest service manager the unit launcher runs on: PrivatePIDs= needs 257
// (ADR-0051 decision 7, operator decision 6).
const MinSystemd = 257

// unitEnd is how a run's unit ended, read from the service manager before it collected the unit
// (ADR-0051 decision 10).
type unitEnd struct {
	Result string // the service's Result: success, exit-code, signal, core-dump, timeout, oom-kill, ...
	Code   int32  // ExecMainCode: CLD_EXITED (1), CLD_KILLED (2), CLD_DUMPED (3); 0 never ran
	Status int32  // ExecMainStatus: the exit status, or the signal
}

// CLD_* (waitid(2)).
const (
	cldExited = 1
	cldKilled = 2
	cldDumped = 3
)

// unitManager is what the unit launcher asks of the service manager: start and stop a run's unit
// (all the polkit rule lets the controller do), watch it end, and read its cgroup. The tests
// replace it.
type unitManager interface {
	// Watch starts watching unit before it is started: its channel gets the unit's end once, when
	// the unit goes inactive or failed; cancel stops the watch.
	Watch(unit string) (end <-chan unitEnd, cancel func(), err error)
	Start(ctx context.Context, unit string) error
	Stop(ctx context.Context, unit string) error
	// CPU is the unit's CPU time in microseconds (its cgroup's cpu.stat usage_usec).
	CPU(ctx context.Context, unit string) (uint64, error)
	// Loaded reports whether the service manager still has the unit (a run left by a crash).
	Loaded(ctx context.Context, unit string) (bool, error)
}

// systemdBus is unitManager over the system bus: a private connection of the controller's, which
// subscribes to the manager's signals and keeps each watched unit's last properties.
type systemdBus struct {
	conn    *dbus.Conn
	sysRoot string // where the cgroup tree is ("" is /sys/fs/cgroup)
	mu      sync.Mutex
	watches map[dbus.ObjectPath]*unitWatch
}

type unitWatch struct {
	props map[string]dbus.Variant
	seen  bool // seen active or activating: an inactive state after it is the end
	sent  bool
	ch    chan unitEnd
}

func dialSystemd() (*systemdBus, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, fmt.Errorf("the system bus: %w", err)
	}
	b := &systemdBus{conn: conn, watches: map[dbus.ObjectPath]*unitWatch{}}
	if err := conn.Object(sdDest, sdPath).Call(sdManager+".Subscribe", 0).Err; err != nil {
		conn.Close()
		return nil, fmt.Errorf("subscribe to the service manager: %w", err)
	}
	if err := conn.AddMatchSignal(dbus.WithMatchInterface(dbusProps), dbus.WithMatchMember("PropertiesChanged"),
		dbus.WithMatchPathNamespace("/org/freedesktop/systemd1/unit")); err != nil {
		conn.Close()
		return nil, fmt.Errorf("watch the service manager's units: %w", err)
	}
	ch := make(chan *dbus.Signal, 256)
	conn.Signal(ch)
	go b.dispatch(ch)
	return b, nil
}

// unitPath is the unit's object path: every byte outside [A-Za-z0-9] escaped as _xx
// (sd_bus_path_encode).
func unitPath(unit string) dbus.ObjectPath {
	var b strings.Builder
	b.WriteString("/org/freedesktop/systemd1/unit/")
	for i := 0; i < len(unit); i++ {
		c := unit[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "_%02x", c)
		}
	}
	return dbus.ObjectPath(b.String())
}

// dispatch keeps each watched unit's properties. The manager sends a unit's type-specific
// properties (the service's Result and ExecMain*) before its generic ones (ActiveState), and
// sends a unit's last change before it collects it, so the end read here is the unit's own.
func (b *systemdBus) dispatch(ch <-chan *dbus.Signal) {
	for s := range ch {
		if s.Name != dbusProps+".PropertiesChanged" || len(s.Body) < 2 {
			continue
		}
		iface, _ := s.Body[0].(string)
		changed, _ := s.Body[1].(map[string]dbus.Variant)
		if iface != sdUnit && iface != sdService {
			continue
		}
		b.mu.Lock()
		w := b.watches[s.Path]
		if w != nil {
			for k, v := range changed {
				w.props[k] = v
			}
			b.settle(w)
		}
		b.mu.Unlock()
	}
	// the connection closed: every open watch ends unseen
	b.mu.Lock()
	for _, w := range b.watches {
		if !w.sent {
			w.sent = true
			close(w.ch)
		}
	}
	b.mu.Unlock()
}

// settle sends the unit's end once it is inactive or failed with no job pending, after having
// started: it was seen activating or active, or it has an invocation id (the manager gives one when
// it starts a unit, so a start that failed at once, or whose changes the manager coalesced, still
// counts). A pending start job's change, which carries the unit's still-inactive state, is not
// its end.
func (b *systemdBus) settle(w *unitWatch) {
	state, _ := w.props["ActiveState"].Value().(string)
	switch state {
	case "activating", "active", "deactivating", "reloading", "refreshing":
		w.seen = true
		return
	case "inactive", "failed":
	default:
		return
	}
	if w.sent || jobPending(w.props["Job"]) || !(w.seen || invoked(w.props["InvocationID"])) {
		return
	}
	e := unitEnd{}
	e.Result, _ = w.props["Result"].Value().(string)
	e.Code, _ = w.props["ExecMainCode"].Value().(int32)
	e.Status, _ = w.props["ExecMainStatus"].Value().(int32)
	w.sent = true
	w.ch <- e
	close(w.ch)
}

// jobPending: a unit's Job property, (id, path), names a job.
func jobPending(v dbus.Variant) bool {
	f, ok := v.Value().([]any)
	if !ok || len(f) == 0 {
		return false
	}
	id, _ := f[0].(uint32)
	return id != 0
}

// invoked: an InvocationID property that is set (not all zero bytes).
func invoked(v dbus.Variant) bool {
	id, _ := v.Value().([]byte)
	for _, c := range id {
		if c != 0 {
			return true
		}
	}
	return false
}

func (b *systemdBus) Watch(unit string) (<-chan unitEnd, func(), error) {
	p := unitPath(unit)
	w := &unitWatch{props: map[string]dbus.Variant{}, ch: make(chan unitEnd, 1)}
	b.mu.Lock()
	if _, dup := b.watches[p]; dup {
		b.mu.Unlock()
		return nil, nil, fmt.Errorf("unit %s is already watched", unit)
	}
	b.watches[p] = w
	b.mu.Unlock()
	return w.ch, func() {
		b.mu.Lock()
		delete(b.watches, p)
		b.mu.Unlock()
	}, nil
}

func (b *systemdBus) Start(ctx context.Context, unit string) error {
	var job dbus.ObjectPath
	return b.conn.Object(sdDest, sdPath).CallWithContext(ctx, sdManager+".StartUnit", 0, unit, "fail").Store(&job)
}

func (b *systemdBus) Stop(ctx context.Context, unit string) error {
	var job dbus.ObjectPath
	err := b.conn.Object(sdDest, sdPath).CallWithContext(ctx, sdManager+".StopUnit", 0, unit, "replace").Store(&job)
	var de dbus.Error
	if errors.As(err, &de) && de.Name == errNoSuchUnit {
		return nil // already gone
	}
	return err
}

func (b *systemdBus) Loaded(ctx context.Context, unit string) (bool, error) {
	var p dbus.ObjectPath
	err := b.conn.Object(sdDest, sdPath).CallWithContext(ctx, sdManager+".GetUnit", 0, unit).Store(&p)
	var de dbus.Error
	if errors.As(err, &de) && de.Name == errNoSuchUnit {
		return false, nil
	}
	return err == nil, err
}

func (b *systemdBus) CPU(ctx context.Context, unit string) (uint64, error) {
	v, err := b.conn.Object(sdDest, unitPath(unit)).GetProperty(sdService + ".ControlGroup")
	if err != nil {
		return 0, err
	}
	cg, _ := v.Value().(string)
	if cg == "" || pathin.HasDotDot(cg) {
		return 0, errors.New("the unit has no cgroup")
	}
	return cgroupCPU(b.sysRoot, cg)
}

// Version is the service manager's major version.
func (b *systemdBus) Version() (int, error) {
	v, err := b.conn.Object(sdDest, sdPath).GetProperty(sdManager + ".Version")
	if err != nil {
		return 0, err
	}
	s, _ := v.Value().(string)
	return parseSystemdVersion(s)
}

func (b *systemdBus) Close() { b.conn.Close() }

// parseSystemdVersion is the major version of a Version property ("257", "259.9-0ubuntu1").
func parseSystemdVersion(s string) (int, error) {
	s = strings.TrimSpace(s)
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	n, err := strconv.Atoi(s[:end])
	if err != nil {
		return 0, fmt.Errorf("the service manager's version %q is not a number", s)
	}
	return n, nil
}

// SystemdVersion is the running service manager's major version, read over the system bus:
// controller check refuses the unit launcher on a host older than MinSystemd.
func SystemdVersion() (int, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return 0, fmt.Errorf("the system bus: %w", err)
	}
	defer conn.Close()
	return (&systemdBus{conn: conn}).Version()
}
