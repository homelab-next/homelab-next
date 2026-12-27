// SPDX-License-Identifier: Apache-2.0

// Package fleetstop is the two switches of the fleet stop (ADR-0047 decision 11): a local stop
// file, which only root on the host sets and clears, and a point's own stop flag, which its
// authenticated routes set and clear. A point is stopped while either is set. Both are read on
// every call, nothing is cached, and a switch that cannot be read reads as stopped.
//
// What it reports names the switch and a fixed reason, never a path: it is served to callers of
// a point's API.
package fleetstop

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
)

// The two switches.
const (
	SwitchStopFile = "stop-file"
	SwitchStopFlag = "stop-flag"
)

// Why a switch holds a point stopped. ReasonBeingStored is a stop under way; every other value
// but ReasonSet means the switch could not be read, or could not be written.
const (
	ReasonSet         = "set"
	ReasonNotAFile    = "not a regular file"
	ReasonNoDirectory = "its directory is missing"
	ReasonPermission  = "permission denied"
	ReasonUnreadable  = "cannot be read"
	ReasonNotStored   = "the stop could not be stored"
	ReasonBeingStored = "a stop is being stored"
)

// Hold is one switch holding a point stopped.
type Hold struct {
	Switch string `json:"switch"`
	Reason string `json:"reason"`
}

// State is what a point reports of itself; HeldBy is empty, never null, when it is not stopped.
type State struct {
	Stopped bool   `json:"fleet_stopped"`
	HeldBy  []Hold `json:"held_by"`
}

// Flag is a point's own stop flag, kept in its own state. Set and Clear leave the old state or
// the new one after a crash. An error from IsSet reads as stopped.
type Flag interface {
	IsSet() (bool, error)
	Set() error
	Clear() error
}

// FS is what reading a switch file needs of the file system.
type FS interface {
	Lstat(name string) (fs.FileInfo, error)
	Stat(name string) (fs.FileInfo, error)
}

type osFS struct{}

func (osFS) Lstat(name string) (fs.FileInfo, error) { return os.Lstat(name) }
func (osFS) Stat(name string) (fs.FileInfo, error)  { return os.Stat(name) }

// Switch is one point's two switches.
type Switch struct {
	file string
	flag Flag
	fs   FS
	// mu orders Stop and Start against Unless.
	mu sync.RWMutex
	// unstored is a stop the flag has not (yet) taken: it holds the point stopped meanwhile.
	unstored atomic.Bool
	// pending counts the Stops under way: they hold from their first step, before the wait
	// for the admits under way.
	pending atomic.Int32
}

// New is the switches of a point with the stop file at stopFile ("" is none) and flag.
func New(stopFile string, flag Flag) *Switch { return NewWithFS(stopFile, flag, osFS{}) }

// NewWithFS is New reading the stop file through fsys.
func NewWithFS(stopFile string, flag Flag, fsys FS) *Switch {
	return &Switch{file: stopFile, flag: flag, fs: fsys}
}

// State reads both switches.
func (s *Switch) State() State {
	st := State{HeldBy: []Hold{}}
	if s.file != "" {
		if reason := readFile(s.fs, s.file); reason != "" {
			st.HeldBy = append(st.HeldBy, Hold{SwitchStopFile, reason})
		}
	}
	set, err := s.flag.IsSet()
	var unread unreadable
	switch {
	case errors.As(err, &unread):
		st.HeldBy = append(st.HeldBy, Hold{SwitchStopFlag, unread.reason})
	case err != nil:
		st.HeldBy = append(st.HeldBy, Hold{SwitchStopFlag, reasonFor(err)})
	case set:
		st.HeldBy = append(st.HeldBy, Hold{SwitchStopFlag, ReasonSet})
	case s.unstored.Load():
		st.HeldBy = append(st.HeldBy, Hold{SwitchStopFlag, ReasonNotStored})
	case s.pending.Load() > 0:
		st.HeldBy = append(st.HeldBy, Hold{SwitchStopFlag, ReasonBeingStored})
	}
	st.Stopped = len(st.HeldBy) > 0
	return st
}

// Unless runs admit unless the point is stopped, and reports the state it decided on. A Stop
// waits for the admits under way, so once Stop has returned none begins and none is half done.
// admit must not call Unless, Stop or Start, and must not wait on a network: a Stop waits for it.
func (s *Switch) Unless(admit func()) State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.State()
	if !st.Stopped {
		admit()
	}
	return st
}

// Stop sets the flag. When the flag cannot be written the point is stopped all the same, until
// this process ends or a Start, and the error says the stop will not survive a restart.
func (s *Switch) Stop() error {
	s.pending.Add(1) // every reader sees the stop from here
	defer s.pending.Add(-1)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unstored.Store(true)
	if err := s.flag.Set(); err != nil {
		return err
	}
	s.unstored.Store(false)
	return nil
}

// Start clears the flag. The stop file stays: only root on the host removes it. A flag whose
// removal fails half-way may be gone while the caller is told that the fleet stays stopped: this
// process then holds the stop itself, until a Start succeeds.
func (s *Switch) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if set, err := s.flag.IsSet(); set || err != nil {
		s.unstored.Store(true)
	}
	if err := s.flag.Clear(); err != nil {
		return err
	}
	s.unstored.Store(false)
	return nil
}

// readFile is why the switch file at path holds, or "" when it is absent. Anything at the name
// holds. Absent means the name is missing from a directory that is there.
func readFile(fsys FS, path string) string {
	fi, err := fsys.Lstat(path)
	switch {
	case err == nil && fi.Mode().IsRegular():
		return ReasonSet
	case err == nil:
		return ReasonNotAFile
	case !errors.Is(err, fs.ErrNotExist):
		return reasonFor(err)
	}
	dir, err := fsys.Stat(filepath.Dir(path))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return ReasonNoDirectory
	case err != nil:
		return reasonFor(err)
	case !dir.IsDir():
		return ReasonUnreadable
	}
	return ""
}

func reasonFor(err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return ReasonPermission
	}
	return ReasonUnreadable
}

type unreadable struct{ reason string }

func (u unreadable) Error() string { return "fleetstop: the stop flag " + u.reason }

// FileFlag is a stop flag kept as a file, for a point with no store: the file's presence is the
// flag. Its directory is the point's own state directory.
type FileFlag struct{ Path string }

// IsSet reads the flag as the stop file is read.
func (f FileFlag) IsSet() (bool, error) {
	switch reason := readFile(osFS{}, f.Path); reason {
	case "":
		return false, nil
	case ReasonSet:
		return true, nil
	default:
		return false, unreadable{reason}
	}
}

// Set creates the file.
func (f FileFlag) Set() error { return f.write("stopped\n") }

// write puts content at the flag's name: a rename of a written file, so a crash leaves the old
// state or the new one.
func (f FileFlag) write(content string) error {
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), ".stop-flag-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // gone already after the rename
	_, werr := tmp.WriteString(content)
	if err := errors.Join(werr, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), f.Path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(f.Path))
}

// Clear removes the file.
func (f FileFlag) Clear() error {
	if err := os.Remove(f.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncDir(filepath.Dir(f.Path))
}

func syncDir(dir string) error {
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
