// SPDX-License-Identifier: Apache-2.0

package fleetstop

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type memFlag struct {
	set                     bool
	readErr, setErr, clrErr error
}

func (m *memFlag) IsSet() (bool, error) { return m.set, m.readErr }
func (m *memFlag) Set() error {
	if m.setErr == nil {
		m.set = true
	}
	return m.setErr
}
func (m *memFlag) Clear() error {
	if m.clrErr == nil {
		m.set = false
	}
	return m.clrErr
}

// failFS answers both calls with one error.
type failFS struct{ lstat, stat error }

func (f failFS) Lstat(string) (fs.FileInfo, error) {
	return nil, &fs.PathError{Path: "/secret/path", Err: f.lstat}
}
func (f failFS) Stat(string) (fs.FileInfo, error) {
	return nil, &fs.PathError{Path: "/secret", Err: f.stat}
}

func holds(t *testing.T, st State, want ...Hold) {
	t.Helper()
	if st.Stopped != (len(want) > 0) || len(st.HeldBy) != len(want) {
		t.Fatalf("state = %+v, want held by %+v", st, want)
	}
	for i := range want {
		if st.HeldBy[i] != want[i] {
			t.Fatalf("held_by[%d] = %+v, want %+v", i, st.HeldBy[i], want[i])
		}
	}
}

func TestTheStopFile(t *testing.T) {
	dir := t.TempDir()
	stop := filepath.Join(dir, "stop")
	at := func(p string) State { return New(p, &memFlag{}).State() }
	holds(t, at(stop))
	holds(t, at(""))

	if err := os.WriteFile(stop, nil, 0o000); err != nil {
		t.Fatal(err)
	}
	// presence is enough: the content is never read
	holds(t, at(stop), Hold{SwitchStopFile, ReasonSet})
	// a parent that is a file
	holds(t, at(filepath.Join(stop, "stop")), Hold{SwitchStopFile, ReasonUnreadable})
	// a missing parent directory is not "absent"
	holds(t, at(filepath.Join(dir, "gone", "stop")), Hold{SwitchStopFile, ReasonNoDirectory})

	for name, make := range map[string]func(string) error{
		"directory":  func(p string) error { return os.Mkdir(p, 0o755) },
		"dangling":   func(p string) error { return os.Symlink(filepath.Join(dir, "nowhere"), p) },
		"socket-ish": func(p string) error { return syscall.Mkfifo(p, 0o600) },
	} {
		p := filepath.Join(dir, name)
		if err := make(p); err != nil {
			t.Fatal(err)
		}
		holds(t, at(p), Hold{SwitchStopFile, ReasonNotAFile})
	}
}

func TestWhatCannotBeReadIsStoppedAndNamesNoPath(t *testing.T) {
	for _, c := range []struct {
		fsys   failFS
		reason string
	}{
		{failFS{lstat: fs.ErrPermission}, ReasonPermission},
		{failFS{lstat: syscall.EIO}, ReasonUnreadable},
		{failFS{lstat: fs.ErrNotExist, stat: fs.ErrPermission}, ReasonPermission},
		{failFS{lstat: fs.ErrNotExist, stat: syscall.EIO}, ReasonUnreadable},
		{failFS{lstat: fs.ErrNotExist, stat: fs.ErrNotExist}, ReasonNoDirectory},
	} {
		st := NewWithFS("/secret/path", &memFlag{}, c.fsys).State()
		holds(t, st, Hold{SwitchStopFile, c.reason})
		body, err := json.Marshal(st)
		if err != nil || strings.Contains(string(body), "secret") {
			t.Fatalf("the state quotes a path: %s (%v)", body, err)
		}
	}
	st := New("", &memFlag{readErr: errors.New("disk /secret")}).State()
	holds(t, st, Hold{SwitchStopFlag, ReasonUnreadable})
	holds(t, New("", &memFlag{readErr: fs.ErrPermission}).State(), Hold{SwitchStopFlag, ReasonPermission})
}

func TestEitherSwitchHoldsAndStartClearsOnlyTheFlag(t *testing.T) {
	stop := filepath.Join(t.TempDir(), "stop")
	flag := &memFlag{}
	s := New(stop, flag)
	if err := os.WriteFile(stop, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(s.Stop(), s.Stop()); err != nil {
		t.Fatal(err)
	}
	holds(t, s.State(), Hold{SwitchStopFile, ReasonSet}, Hold{SwitchStopFlag, ReasonSet})
	// the stop file removed while the flag is set: still stopped
	if err := os.Remove(stop); err != nil {
		t.Fatal(err)
	}
	holds(t, s.State(), Hold{SwitchStopFlag, ReasonSet})
	if err := os.WriteFile(stop, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	holds(t, s.State(), Hold{SwitchStopFile, ReasonSet})
}

func TestAStopThatCannotBeStoredHoldsAllTheSame(t *testing.T) {
	flag := &memFlag{setErr: errors.New("read-only"), clrErr: errors.New("read-only")}
	s := New("", flag)
	if s.Stop() == nil {
		t.Fatal("Stop hid the write error")
	}
	holds(t, s.State(), Hold{SwitchStopFlag, ReasonNotStored})
	if s.Start() == nil {
		t.Fatal("Start hid the write error")
	}
	holds(t, s.State(), Hold{SwitchStopFlag, ReasonNotStored})
	flag.clrErr = nil
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	holds(t, s.State())
}

// halfFlag removes the flag and then reports that it could not (a directory that does not sync).
type halfFlag struct{ memFlag }

func (h *halfFlag) Clear() error {
	h.set = false
	return errors.New("sync failed")
}

func TestAStartThatFailsHalfWayStaysStopped(t *testing.T) {
	f := &halfFlag{}
	f.set = true
	s := New("", f)
	if err := s.Start(); err == nil {
		t.Fatal("a failed clear was reported as a start")
	}
	if !s.State().Stopped {
		t.Fatal("told that the fleet stays stopped, and it runs")
	}
	never := New("", &halfFlag{})
	if err := never.Start(); err == nil || never.State().Stopped {
		t.Fatalf("a failed start stopped a running fleet (%v)", err)
	}
}

func TestStopWaitsForAnAdmissionUnderWay(t *testing.T) {
	s := New("", &memFlag{})
	entered, release, stopped := make(chan struct{}), make(chan struct{}), make(chan error)
	go s.Unless(func() { close(entered); <-release })
	<-entered
	go func() { stopped <- s.Stop() }()
	select {
	case <-stopped:
		t.Fatal("Stop returned while an admission was under way")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	ran := false
	holds(t, s.Unless(func() { ran = true }), Hold{SwitchStopFlag, ReasonSet})
	if ran {
		t.Fatal("admitted while stopped")
	}
}

func TestTheFileFlag(t *testing.T) {
	dir := t.TempDir()
	f := FileFlag{filepath.Join(dir, "flag")}
	s := New("", f)
	holds(t, s.State())
	if err := errors.Join(s.Stop(), s.Stop()); err != nil {
		t.Fatal(err)
	}
	holds(t, New("", f).State(), Hold{SwitchStopFlag, ReasonSet})
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Fatalf("temporary files left: %v", left)
	}
	if err := errors.Join(s.Start(), s.Start()); err != nil {
		t.Fatal(err)
	}
	holds(t, s.State())
	gone := FileFlag{filepath.Join(dir, "gone", "flag")}
	holds(t, New("", gone).State(), Hold{SwitchStopFlag, ReasonNoDirectory})
}

// A stop holds for every reader from its first step, not from the end of its wait.
func TestAStopHoldsWhileItStillWaits(t *testing.T) {
	s := New("", &memFlag{})
	entered, release, stopped := make(chan struct{}), make(chan struct{}), make(chan error)
	go s.Unless(func() { close(entered); <-release })
	<-entered
	go func() { stopped <- s.Stop() }()
	deadline := time.Now().Add(10 * time.Second)
	for !s.State().Stopped {
		if time.Now().After(deadline) {
			t.Fatal("a stop under way is not seen")
		}
		time.Sleep(time.Millisecond)
	}
	holds(t, s.State(), Hold{SwitchStopFlag, ReasonBeingStored})
	close(release)
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	holds(t, s.State(), Hold{SwitchStopFlag, ReasonSet})
}
