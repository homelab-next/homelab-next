// SPDX-License-Identifier: Apache-2.0

package fleetstop

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// flagHolds says whether the stop flag holds with reason.
func flagHolds(t *testing.T, s *Scoped, reason string) {
	t.Helper()
	st, _ := s.State()
	for _, h := range st.HeldBy {
		if h.Switch == SwitchStopFlag && h.Reason == reason {
			return
		}
	}
	t.Fatalf("state = %+v, want the stop flag held: %s", st, reason)
}

func readOnly(t *testing.T, dir string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}

func TestAWideningThatCannotBeStoredSaysSo(t *testing.T) {
	for name, withFile := range map[string]bool{"flag alone": false, "with a stop file": true} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			stop, flag := filepath.Join(t.TempDir(), "stop"), filepath.Join(dir, "flag")
			s := NewScoped(stop, flag)
			if err := s.Stop(ScopeAgents); err != nil {
				t.Fatal(err)
			}
			if withFile {
				if err := os.WriteFile(stop, nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			readOnly(t, dir)
			if s.Stop(ScopeAll) == nil {
				t.Fatal("Stop hid the write error")
			}
			scopeIs(t, s, ScopeAll)
			flagHolds(t, s, ReasonNotStored)
			// a later, narrower stop keeps the wide one that is held in memory
			if s.Stop(ScopeAgents) == nil {
				t.Fatal("Stop hid the write error")
			}
			scopeIs(t, s, ScopeAll)
			// what a restart reads is the narrow one
			if _, scope := NewScoped(stop, flag).State(); scope != ScopeAgents {
				t.Fatalf("after a restart: %q", scope)
			}
		})
	}
}

// halfClear removes the flag and then fails, as a directory that cannot be synced does.
type halfClear struct{ *scopedFlag }

func (h halfClear) Clear() error {
	if err := h.scopedFlag.Clear(); err != nil {
		return err
	}
	return errors.New("the directory cannot be synced")
}

func TestAStartThatFailsHalfWayKeepsTheScope(t *testing.T) {
	for _, scope := range []string{ScopeAgents, ScopeAll} {
		flag := filepath.Join(t.TempDir(), "flag")
		if err := NewScoped("", flag).Stop(scope); err != nil {
			t.Fatal(err)
		}
		s := NewScoped("", flag) // a restart: the scope is on the disk only
		s.sw.flag = halfClear{s.flag}
		if s.Start() == nil {
			t.Fatal("Start hid the error")
		}
		scopeIs(t, s, scope)
		flagHolds(t, s, ReasonNotStored)
	}
}

func TestAStopOverAnUnreadableFlagStoresTheWideScope(t *testing.T) {
	s, stop, flag := scoped(t)
	if err := os.WriteFile(flag, []byte("agen"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(ScopeAgents); err != nil {
		t.Fatal(err)
	}
	scopeIs(t, NewScoped(stop, flag), ScopeAll)
}

func TestAStopWaitsForTheAdmitsUnderWay(t *testing.T) {
	s, _, _ := scoped(t)
	in, leave, stopped := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go s.Admit(true, func() { close(in); <-leave })
	<-in
	go func() { stopped <- s.Stop(ScopeAgents) }()
	select {
	case <-stopped:
		t.Fatal("Stop returned while an admit was under way")
	case <-time.After(100 * time.Millisecond):
	}
	close(leave)
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
}
