// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// SupervisorCommand is the controller's subcommand that runs one session's supervisor
// (`controller agent-supervisor RECORD_FD -- BODY [ARG...]`). The development launcher starts it
// as /proc/self/exe, so the supervisor is the controller's own code, never a file a session could
// replace.
const SupervisorCommand = "agent-supervisor"

// supervisorRecord is what the supervisor writes to its record pipe when the body ended.
type supervisorRecord struct {
	Code      *int  `json:"code,omitempty"`
	Signal    *int  `json:"signal,omitempty"`
	Stopped   bool  `json:"stopped"`
	Lost      bool  `json:"lost,omitempty"`
	Survivors []int `json:"survivors,omitempty"`
	// preset is a class the launcher decided from how the run ended before any stream was read
	// (the unit launcher: an OOM kill, the RuntimeMaxSec= backstop, a unit that never ran), with
	// detail saying why; never on the supervisor's pipe
	preset *runner.Class
	detail string
}

// Supervise is a session's supervisor: what the unit's cgroup is under the unit launcher
// (ADR-0051 decisions 7 and 9), on a host with no systemd. args are RECORD_FD [--group-only] --
// BODY [ARG...].
//
// It makes itself a child subreaper, so a descendant that calls setsid and whose parent exits is
// re-parented to it, and starts the body in a session of its own. When the body exits, or on
// SIGTERM (the launcher's stop), it kills every descendant left, the re-parented ones included,
// and reaps them, as a unit's stop ends its whole cgroup: a body that hands its turn to a detached
// process (a per-home gateway that outlives its caller) loses that process with the run. It writes
// how the body ended to RECORD_FD, an inherited pipe the body never gets (every other descriptor
// is close-on-exec), never a file under the run's root where a body sharing the uid could plant
// one first. A process is signalled only through a pidfd, after checking through it that the
// process is still a descendant. --group-only is the suite's defective launcher: it kills only the
// body's process group. It returns the supervisor's exit status: 0 once the record is written.
func Supervise(args []string) int {
	sep := slices.Index(args, "--")
	if sep < 1 || sep == len(args)-1 {
		fmt.Fprintln(os.Stderr, "agent-supervisor: usage: agent-supervisor RECORD_FD [--group-only] -- BODY [ARG...]")
		return 2
	}
	fd, err := strconv.Atoi(args[0])
	if err != nil || fd < 3 {
		fmt.Fprintln(os.Stderr, "agent-supervisor: RECORD_FD is not a descriptor above 2")
		return 2
	}
	groupOnly := slices.Contains(args[1:sep], "--group-only")
	out := os.NewFile(uintptr(fd), "record")
	if out == nil {
		return 2
	}
	unix.CloseOnExec(fd)
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		fmt.Fprintln(os.Stderr, "agent-supervisor: cannot become a child subreaper:", err)
		return 70
	}
	stops := make(chan os.Signal, 1)
	signal.Notify(stops, syscall.SIGTERM)
	body := exec.Command(args[sep+1], args[sep+2:]...)
	body.Stdin, body.Stdout, body.Stderr = nil, os.Stdout, os.Stderr
	body.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	rec := supervisorRecord{}
	if err := body.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "agent-supervisor: start the body:", err)
		code := 127
		rec.Code = &code
		return writeRecord(out, rec)
	}
	bodyPID.Store(int64(body.Process.Pid))
	waited := make(chan struct{})
	go func() {
		// reap children until the body's status is kept, or none is left to reap
		defer close(waited)
		for !bodyDone() {
			if !reapOne(0) {
				return
			}
		}
	}()
	select {
	case <-waited:
	case <-stops:
		rec.Stopped = true
		sweep(body.Process.Pid, groupOnly)
		<-waited
	}
	rec.Survivors = sweep(body.Process.Pid, groupOnly && rec.Stopped)
	// The run's inputs (its gateway key and tokens among them) go with the body, here and not
	// only in the launcher: a controller that crashed never removes its run's directory, and the
	// key must not outlive the session that held it. A link put in its place is removed, never
	// followed.
	if d := os.Getenv("CREDENTIALS_DIRECTORY"); filepath.IsAbs(d) {
		_ = os.RemoveAll(d)
	}
	status, got := bodyStatus()
	switch {
	case !got:
		rec.Lost = true // nothing kept the body's status: never a clean exit
	case status.Signaled():
		sig := int(status.Signal())
		rec.Signal = &sig
	default:
		c := status.ExitStatus()
		rec.Code = &c
	}
	return writeRecord(out, rec)
}

func writeRecord(out *os.File, rec supervisorRecord) int {
	defer out.Close()
	if err := json.NewEncoder(out).Encode(rec); err != nil {
		return 1
	}
	return 0
}

// sweep kills and reaps what is left of the run; the pids still alive after it (none, normally).
func sweep(body int, groupOnly bool) []int {
	if groupOnly {
		_ = unix.Kill(-body, unix.SIGKILL)
		reapAll()
		return nil
	}
	me := os.Getpid()
	for range 50 { // a fork racing the sweep is caught by the next pass
		pids := descendants(me)
		if len(pids) == 0 {
			break
		}
		ours := map[int]bool{me: true}
		for _, p := range pids {
			ours[p] = true
		}
		for _, p := range pids {
			killIfOurs(p, ours)
		}
		reapAll()
	}
	reapAll()
	var left []int
	for _, p := range descendants(me) {
		if running(p) {
			left = append(left, p)
		}
	}
	return left
}

// The body's pid and wait status, kept by whichever reap collects it: a sweep reaps every child
// it can, the body included, so the status must never be lost to it.
var (
	bodyPID  atomic.Int64
	statusMu sync.Mutex
	kept     *unix.WaitStatus
)

func bodyDone() bool { _, ok := bodyStatus(); return ok }

func bodyStatus() (unix.WaitStatus, bool) {
	statusMu.Lock()
	defer statusMu.Unlock()
	if kept == nil {
		return 0, false
	}
	return *kept, true
}

// reapOne reaps one child (options 0 blocks, unix.WNOHANG does not), keeping the body's status;
// false when there was none to reap.
func reapOne(options int) bool {
	for {
		var ws unix.WaitStatus
		p, err := unix.Wait4(-1, &ws, options, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || p <= 0 {
			return false
		}
		if int64(p) == bodyPID.Load() {
			statusMu.Lock()
			kept = &ws
			statusMu.Unlock()
		}
		return true
	}
}

func reapAll() {
	for reapOne(unix.WNOHANG) {
	}
}

// killIfOurs sends SIGKILL to pid through a pidfd, after checking through it that pid's parent
// is still one of ours: a pid freed and reused between the scan and the signal is never signalled.
func killIfOurs(pid int, ours map[int]bool) {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	if pp, ok := procStat(pid); ok && ours[pp.ppid] {
		_ = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
	}
}

type stat struct {
	state      string
	ppid       int
	utime, sys uint64
}

// procStat reads /proc/<pid>/stat's state, parent and CPU time.
func procStat(pid int) (stat, bool) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return stat{}, false
	}
	s := string(data)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return stat{}, false
	}
	f := strings.Fields(s[i+1:]) // state, ppid, pgrp, session, tty, tpgid, flags, minflt, cminflt, majflt, cmajflt, utime, stime
	if len(f) < 13 {
		return stat{}, false
	}
	ppid, err := strconv.Atoi(f[1])
	if err != nil {
		return stat{}, false
	}
	ut, _ := strconv.ParseUint(f[11], 10, 64)
	st, _ := strconv.ParseUint(f[12], 10, 64)
	return stat{state: f[0], ppid: ppid, utime: ut, sys: st}, true
}

func running(pid int) bool {
	st, ok := procStat(pid)
	return ok && st.state != "Z" && st.state != "X"
}

// descendants are root's descendants, by a /proc scan.
func descendants(root int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	children := map[int][]int{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if st, ok := procStat(pid); ok {
			children[st.ppid] = append(children[st.ppid], pid)
		}
	}
	var out []int
	todo := slices.Clone(children[root])
	for len(todo) > 0 {
		p := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		out = append(out, p)
		todo = append(todo, children[p]...)
	}
	return out
}

// cpuTicks is the CPU time of root and its descendants: the development launcher's cpu liveness
// (the unit launcher reads its unit's cpu.stat).
func cpuTicks(root int) uint64 {
	var total uint64
	for _, p := range append(descendants(root), root) {
		if st, ok := procStat(p); ok {
			total += st.utime + st.sys
		}
	}
	return total
}
