// SPDX-License-Identifier: Apache-2.0

package fleetstop

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
)

// The two scopes of a stop (ADR-0047 decision 11): the agents' keys, or those and every
// service key.
const (
	ScopeAgents = "agents"
	ScopeAll    = "all"
)

// Scoped is a Switch whose stop flag is a file that keeps the stop's scope (the gateway's).
//
// The stop file alone means ScopeAgents, the fleet stop's default. A switch that cannot be read
// means ScopeAll: what it was set to is not known, and it fails closed. A stop only widens a
// scope; only Start narrows one.
type Scoped struct {
	sw   *Switch
	flag *scopedFlag
	// mu orders Stop and Start: a Stop decides the scope it writes from the one in place.
	mu sync.Mutex
}

// NewScoped is the switches with the stop file at stopFile ("" is none) and the flag at flagPath.
func NewScoped(stopFile, flagPath string) *Scoped {
	f := &scopedFlag{file: FileFlag{flagPath}}
	return &Scoped{sw: New(stopFile, f), flag: f}
}

// State reads both switches; the scope is "" when nothing holds.
func (s *Scoped) State() (State, string) {
	st := s.sw.State()
	// a wider scope held in memory only is not what a restart would keep: say so
	if unstored := s.unstoredScope(); unstored != "" {
		for i, h := range st.HeldBy {
			stored := s.flag.stored()
			if h.Switch != SwitchStopFlag || h.Reason != ReasonSet || wider(stored, unstored) == stored {
				continue
			}
			st.HeldBy[i].Reason = ReasonNotStored
			if s.sw.pending.Load() > 0 {
				st.HeldBy[i].Reason = ReasonBeingStored
			}
		}
	}
	scope := ""
	for _, h := range st.HeldBy {
		held := ScopeAll
		switch {
		case h.Switch == SwitchStopFile && h.Reason == ReasonSet:
			held = ScopeAgents
		case h.Switch == SwitchStopFlag && h.Reason == ReasonSet:
			// a stop not yet, or never, stored may be wider than the one in the file
			held = wider(s.flag.stored(), s.unstoredScope())
		case h.Reason == ReasonNotStored, h.Reason == ReasonBeingStored:
			held = wider(ScopeAgents, s.unstoredScope())
		}
		scope = wider(scope, held)
	}
	return st, scope
}

// Admit runs admit unless the point is stopped for this caller, and says whether it ran. An
// agent's caller is stopped by either scope, any other by ScopeAll only. A Stop waits for the
// admits under way, so admit must not wait on a network (Switch.Unless).
func (s *Scoped) Admit(agent bool, admit func()) bool {
	s.sw.mu.RLock()
	defer s.sw.mu.RUnlock()
	if st, scope := s.State(); st.Stopped && (agent || scope == ScopeAll) {
		return false
	}
	admit()
	return true
}

// Stop sets the flag to scope, or keeps the wider one in place. Anything but ScopeAgents is
// ScopeAll. An error means what Switch.Stop's does: stopped, and not over a restart.
func (s *Scoped) Stop(scope string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if scope != ScopeAgents {
		scope = ScopeAll
	}
	if set, err := s.flag.IsSet(); err != nil || set {
		scope = wider(scope, s.flag.stored())
	}
	scope = wider(scope, s.unstoredScope())
	s.flag.want.Store(&scope)
	return s.sw.Stop()
}

// Start clears the flag. The stop file stays: only root on the host removes it.
func (s *Scoped) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// a start that fails leaves the stop at the scope it had, also one read from the disk
	if scope := wider(s.flag.stored(), s.unstoredScope()); scope != "" {
		s.flag.want.Store(&scope)
	}
	return s.sw.Start()
}

// unstoredScope is the scope of a stop the flag has not (yet) taken, "" when there is none.
func (s *Scoped) unstoredScope() string {
	if !s.sw.unstored.Load() && s.sw.pending.Load() == 0 {
		return ""
	}
	if p := s.flag.want.Load(); p != nil {
		return *p
	}
	return ""
}

// wider is the wider of two scopes; "" is none.
func wider(a, b string) string {
	switch {
	case a == ScopeAll || b == ScopeAll:
		return ScopeAll
	case a == ScopeAgents || b == ScopeAgents:
		return ScopeAgents
	}
	return ""
}

// scopedFlag is a FileFlag whose content is the scope: "agents" or "all" and a newline. Any other
// content (empty, half written, edited) reads as unreadable.
type scopedFlag struct {
	file FileFlag
	want atomic.Pointer[string] // the scope Set writes
}

func (f *scopedFlag) read() (string, error) {
	switch reason := readFile(osFS{}, f.file.Path); reason {
	case "":
		return "", nil
	case ReasonSet:
	default:
		return "", unreadable{reason}
	}
	// no follow and no block: the name may have been swapped since it was looked at
	r, err := os.OpenFile(f.file.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", unreadable{reasonFor(err)}
	}
	defer r.Close()
	if fi, err := r.Stat(); err != nil || !fi.Mode().IsRegular() {
		return "", unreadable{ReasonNotAFile}
	}
	data, err := io.ReadAll(io.LimitReader(r, 16))
	if err != nil {
		return "", unreadable{ReasonUnreadable}
	}
	switch string(data) {
	case ScopeAgents + "\n":
		return ScopeAgents, nil
	case ScopeAll + "\n":
		return ScopeAll, nil
	}
	return "", unreadable{ReasonUnreadable}
}

// stored is the scope in the file: ScopeAll when it cannot be read, "" when there is none.
func (f *scopedFlag) stored() string {
	scope, err := f.read()
	if err != nil {
		return ScopeAll
	}
	return scope
}

func (f *scopedFlag) IsSet() (bool, error) {
	scope, err := f.read()
	return scope != "", err
}

func (f *scopedFlag) Set() error {
	scope := ScopeAll
	if p := f.want.Load(); p != nil {
		scope = *p
	}
	return f.file.write(scope + "\n")
}

func (f *scopedFlag) Clear() error { return f.file.Clear() }
