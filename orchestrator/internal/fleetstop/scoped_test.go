// SPDX-License-Identifier: Apache-2.0

package fleetstop

import (
	"os"
	"path/filepath"
	"testing"
)

func scoped(t *testing.T) (*Scoped, string, string) {
	t.Helper()
	dir := t.TempDir()
	stop, flag := filepath.Join(dir, "stop"), filepath.Join(dir, "flag")
	return NewScoped(stop, flag), stop, flag
}

func scopeIs(t *testing.T, s *Scoped, want string) {
	t.Helper()
	st, scope := s.State()
	if scope != want || st.Stopped != (want != "") {
		t.Fatalf("state = %+v scope %q, want %q", st, scope, want)
	}
	admits := func(agent bool) bool { return s.Admit(agent, func() {}) }
	if admits(true) != (want == "") || admits(false) != (want != ScopeAll) {
		t.Fatalf("scope %q admits agent %v, service %v", want, admits(true), admits(false))
	}
}

func TestScopeOfEachSwitch(t *testing.T) {
	s, stop, flag := scoped(t)
	scopeIs(t, s, "")
	if err := os.WriteFile(stop, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	scopeIs(t, s, ScopeAgents)
	if err := s.Stop(ScopeAll); err != nil {
		t.Fatal(err)
	}
	scopeIs(t, s, ScopeAll)
	if err := os.Remove(stop); err != nil {
		t.Fatal(err)
	}
	// a stop never narrows, a restart keeps the scope, only Start clears
	if err := s.Stop(ScopeAgents); err != nil {
		t.Fatal(err)
	}
	scopeIs(t, NewScoped(stop, flag), ScopeAll)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	scopeIs(t, s, "")
	if err := s.Stop(ScopeAgents); err != nil {
		t.Fatal(err)
	}
	scopeIs(t, NewScoped(stop, flag), ScopeAgents)
	// a scope that is no scope is the wide one
	if err := s.Stop("everything"); err != nil {
		t.Fatal(err)
	}
	scopeIs(t, s, ScopeAll)
}

func TestAFlagThatCannotBeReadStopsEverything(t *testing.T) {
	for name, make := range map[string]func(string) error{
		"directory":    func(p string) error { return os.Mkdir(p, 0o755) },
		"empty":        func(p string) error { return os.WriteFile(p, nil, 0o600) },
		"half written": func(p string) error { return os.WriteFile(p, []byte("agen"), 0o600) },
		"no newline":   func(p string) error { return os.WriteFile(p, []byte("agents"), 0o600) },
		"more":         func(p string) error { return os.WriteFile(p, []byte("agents\nagents\n"), 0o600) },
		"unreadable":   func(p string) error { return os.WriteFile(p, []byte("agents\n"), 0o000) },
		"symlink":      func(p string) error { return os.Symlink(p+".target", p) },
	} {
		t.Run(name, func(t *testing.T) {
			if name == "unreadable" && os.Geteuid() == 0 {
				t.Skip("root reads any file")
			}
			s, _, flag := scoped(t)
			if err := make(flag); err != nil {
				t.Fatal(err)
			}
			scopeIs(t, s, ScopeAll)
		})
	}
}

func TestAStopFileThatCannotBeReadStopsEverything(t *testing.T) {
	s, stop, _ := scoped(t)
	if err := os.Mkdir(stop, 0o755); err != nil {
		t.Fatal(err)
	}
	scopeIs(t, s, ScopeAll)
}

func TestAScopedStopThatCannotBeStoredHoldsItsScope(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "gone", "flag")
	for _, scope := range []string{ScopeAgents, ScopeAll} {
		s := NewScoped("", missing)
		if s.Stop(scope) == nil {
			t.Fatal("Stop hid the write error")
		}
		st, got := s.State()
		if !st.Stopped || got != ScopeAll { // the missing directory is itself unreadable
			t.Fatalf("%+v %q", st, got)
		}
	}
	// the flag readable and not writable: the stop holds with the scope asked
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	dir := t.TempDir()
	s := NewScoped("", filepath.Join(dir, "flag"))
	if err := s.Stop(ScopeAgents); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if s.Stop(ScopeAll) == nil {
		t.Fatal("Stop hid the write error")
	}
	scopeIs(t, s, ScopeAll)
}
