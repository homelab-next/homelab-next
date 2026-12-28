// SPDX-License-Identifier: Apache-2.0

package runpack

// The controller's part of a run's report (ADR-0068 decisions 6 to 10): it hands the helper
// `hnx agent run report` its own copies of what a finished run left, and reads the outcome the
// helper stored without trusting it. It reads no report.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/safefs"
)

// The states of a report (ADR-0068 decision 8). The helper writes the first four; ReportError is
// the controller's, for a helper that failed.
const (
	ReportApplied    = "applied"
	ReportNone       = "none"
	ReportRefused    = "refused"
	ReportNotApplied = "not-applied"
	ReportError      = "error"
)

// The classes the controller itself records.
const (
	ReportNoPack = "no-pack"
	// ReportNoRecord is the class of an error that is not tried again: the run's folder is gone.
	ReportNoRecord = "no-record"
)

// reportClasses is the closed list of a helper's classes, by state.
var reportClasses = map[string][]string{
	ReportApplied: {""},
	ReportNone:    {""},
	ReportRefused: {"expect-rev", "per-key", "retire-cap", "record-cap", "byte-cap", "deny", "source", "label",
		"schema", "budget", "pending-full", "ambiguous", "unreadable", "secret", "profile", "mismatch", "duplicate"},
	ReportNotApplied: {"run-state", ReportNoPack},
}

// maxOutcomeBytes bounds outcome.json: names, numbers and digests.
const maxOutcomeBytes = 16 << 10

const outcomeFile = "outcome.json"

// The files of one call, in the run's folder under Reporter.Dir. The launcher copies the folder's
// files as credentials; a run that left no report.json has no report file.
const (
	ReportRequestFile = "request"
	ReportAnswerFile  = "answer"
	ReportCopyFile    = "report"
)

// The service manager holds all credentials of one unit together to 1 MiB, and the report unit's
// are the request, the answer and the report file. A stored answer alone may be that large, so
// the helper is given its end, where the marked block stands (ADR-0068).
const (
	credentialLimit = 1 << 20
	// credentialRoom is left for what is not a file's content.
	credentialRoom = 64 << 10
	// maxRequestFile bounds the request: a run id, a state, a time, two digests and two counts.
	maxRequestFile = 4 << 10
	// MaxAnswerTail is the most bytes of an answer that are handed over.
	MaxAnswerTail = 512 << 10
	// MaxReportFile is the most bytes of a runtime's report file that are handed over.
	MaxReportFile = 256 << 10
)

// The sum stays under the limit, or this does not compile.
const _ = uint(credentialLimit - credentialRoom - maxRequestFile - MaxAnswerTail - MaxReportFile)

// answerTail is the end of answer, at most MaxAnswerTail bytes from the start of a line, and
// whether anything was left off. A last line longer than that leaves nothing.
func answerTail(answer string) (string, bool) {
	if len(answer) <= MaxAnswerTail {
		return answer, false
	}
	at := len(answer) - MaxAnswerTail
	if answer[at-1] != '\n' {
		i := strings.IndexByte(answer[at:], '\n')
		if i < 0 {
			return "", true
		}
		at += i + 1
	}
	return answer[at:], true
}

// ReportRequest is the helper's input (schema agent/run_report_request).
type ReportRequest struct {
	RunID        string `json:"run_id"`
	State        string `json:"state"`
	FinishedAt   string `json:"finished_at"`
	PackID       string `json:"pack_id,omitempty"`
	PromptSHA256 string `json:"prompt_sha256,omitempty"`
	// AnswerCut: the answer file holds the end of the answer only, which was AnswerBytes long.
	AnswerCut   bool `json:"answer_cut,omitempty"`
	AnswerBytes int  `json:"answer_bytes,omitempty"`
}

// ReportLaunch runs the report helper once for runID, on the files in dir, until it ends or ctx
// does, and returns its exit status. It must stop the helper when ctx ends.
type ReportLaunch func(ctx context.Context, runID, dir string) (int, error)

// Reporter has the reports of finished runs handled.
type Reporter struct {
	// RecordsDir is the run records directory.
	RecordsDir string
	// Dir holds each run's folder of copies while its report is not handled, 0700.
	Dir string
	// Limit bounds one call of the helper.
	Limit  time.Duration
	Launch ReportLaunch
	// Retire runs the retention command once; nil = none.
	Retire func(ctx context.Context) (int, error)
	// Logf receives why a report has no outcome; nil = none. It is never given a byte of an
	// answer or a report.
	Logf func(format string, args ...any)
}

func (r *Reporter) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	}
}

// Copy makes runID's folder and returns where the runtime's report.json is to be copied; "" when
// it cannot be, and the helper then takes the report from the answer.
func (r *Reporter) Copy(runID string) string {
	if !runIDRe.MatchString(runID) {
		return ""
	}
	dir := filepath.Join(r.Dir, runID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		r.logf("runpack: run=%s no copy of a report file can be kept: %v", runID, err)
		return ""
	}
	return filepath.Join(dir, ReportCopyFile)
}

// Discard removes runID's copies.
func (r *Reporter) Discard(runID string) {
	if !runIDRe.MatchString(runID) {
		return
	}
	dir := filepath.Join(r.Dir, runID)
	for _, n := range []string{ReportRequestFile, ReportAnswerFile, ReportCopyFile} {
		_ = os.Remove(filepath.Join(dir, n))
	}
	_ = os.Remove(dir)
}

// Report has the report of a finished run handled and returns its state and class, each one of
// this package's constants. ok is false when parent was cancelled meanwhile: nothing is known,
// and the call is made again. An outcome that is stored already is returned without a call.
func (r *Reporter) Report(parent context.Context, req ReportRequest, answer string) (state, class string, ok bool) {
	fail := func(err error) (string, string, bool) {
		if errors.Is(parent.Err(), context.Canceled) {
			return "", "", false
		}
		r.logf("runpack: run=%s report: %v", req.RunID, err)
		return ReportError, "", true
	}
	if !runIDRe.MatchString(req.RunID) {
		return fail(errors.New("the run id is not 32 lower-case hex digits"))
	}
	if r.gone(req.RunID) {
		r.Discard(req.RunID)
		r.logf("runpack: run=%s report: the run's record is gone", req.RunID)
		return ReportError, ReportNoRecord, true
	}
	if state, class, err := r.outcome(req.RunID); err == nil {
		r.Discard(req.RunID)
		return state, class, true
	}
	if err := r.writeCall(req, answer); err != nil {
		return fail(fmt.Errorf("the helper's input: %w", err))
	}
	status, err := r.run(parent, func(ctx context.Context) (int, error) {
		return r.Launch(ctx, req.RunID, filepath.Join(r.Dir, req.RunID))
	})
	switch {
	case err != nil:
		return fail(err)
	case status != 0:
		return fail(fmt.Errorf("the helper's exit status is %d", status))
	}
	state, class, err = r.outcome(req.RunID)
	if err != nil {
		return fail(err)
	}
	r.Discard(req.RunID)
	return state, class, true
}

// RunRetire runs the retention command once.
func (r *Reporter) RunRetire(ctx context.Context) error {
	if r.Retire == nil {
		return nil
	}
	status, err := r.run(ctx, r.Retire)
	if err == nil && status != 0 {
		err = fmt.Errorf("the command's exit status is %d", status)
	}
	return err
}

// run calls launch within the limit, on its own goroutine: a launcher that hangs holds that one,
// never the caller.
func (r *Reporter) run(parent context.Context, launch func(context.Context) (int, error)) (int, error) {
	ctx, cancel := context.WithTimeout(parent, r.Limit)
	defer cancel()
	type end struct {
		status int
		err    error
	}
	done := make(chan end, 1)
	go func() {
		status, err := launch(ctx)
		done <- end{status, err}
	}()
	select {
	case e := <-done:
		if ctx.Err() != nil {
			return 0, fmt.Errorf("no end within %s: %w", r.Limit, ctx.Err())
		}
		return e.status, e.err
	case <-ctx.Done():
		return 0, fmt.Errorf("no end within %s: %w", r.Limit, ctx.Err())
	}
}

// gone: the records directory can be read and holds no result of this run. A directory that
// cannot be read proves nothing.
func (r *Reporter) gone(runID string) bool {
	if info, err := os.Stat(r.RecordsDir); err != nil || !info.IsDir() {
		return false
	}
	_, err := os.Lstat(filepath.Join(r.RecordsDir, runID, resultFile))
	return errors.Is(err, fs.ErrNotExist)
}

// outcome reads outcome.json as result.json is read; what it returns are this package's own
// constants, never the file's bytes.
func (r *Reporter) outcome(runID string) (state, class string, err error) {
	raw, err := safefs.FS{Root: r.RecordsDir, Label: "run records"}.ReadFile(runID+"/"+outcomeFile, maxOutcomeBytes)
	if err != nil {
		return "", "", fmt.Errorf("outcome.json: %w", err)
	}
	var o struct {
		RunID string `json:"run_id"`
		State string `json:"state"`
		Class string `json:"class"`
	}
	if err := json.Unmarshal(raw, &o); err != nil || o.RunID != runID {
		return "", "", errors.New("outcome.json is not this run's outcome")
	}
	for s, classes := range reportClasses {
		if i := slices.Index(classes, o.Class); s == o.State && i >= 0 {
			return s, classes[i], nil
		}
	}
	return "", "", errors.New("outcome.json has no known state and class")
}

// writeCall writes the request and the answer's end, the controller's own 0600 files.
func (r *Reporter) writeCall(req ReportRequest, answer string) error {
	tail, cut := answerTail(answer)
	if cut {
		req.AnswerCut, req.AnswerBytes = true, len(answer)
	}
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if len(data) > maxRequestFile {
		return errors.New("the request is too large")
	}
	if err := os.MkdirAll(filepath.Join(r.Dir, req.RunID), 0o700); err != nil {
		return err
	}
	for name, content := range map[string][]byte{ReportRequestFile: data, ReportAnswerFile: []byte(tail)} {
		if err := writeOwn(filepath.Join(r.Dir, req.RunID, name), content); err != nil {
			return err
		}
	}
	return nil
}

// writeOwn replaces path with data, 0600, following no link.
func writeOwn(path string, data []byte) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// ReportCommand is the development launcher's ReportLaunch: argv with the records directory, the
// retention and the run's files, run as the controller's own user. It isolates nothing.
func ReportCommand(argv []string, recordsDir string, keepDays int, env []string) ReportLaunch {
	return func(ctx context.Context, runID, dir string) (int, error) {
		return runCommand(ctx, append(slices.Clone(argv),
			"--records", recordsDir, "--keep-days", strconv.Itoa(keepDays), runID,
			"--request", filepath.Join(dir, ReportRequestFile), "--answer", filepath.Join(dir, ReportAnswerFile),
			"--report-file", filepath.Join(dir, ReportCopyFile)), env)
	}
}

// RetireCommand is the development launcher's retention call.
func RetireCommand(argv []string, recordsDir string, keepDays int, env []string) func(context.Context) (int, error) {
	return func(ctx context.Context) (int, error) {
		return runCommand(ctx, append(slices.Clone(argv), "--records", recordsDir, "--keep-days", strconv.Itoa(keepDays)), env)
	}
}

// runCommand runs argv in its own process group, killed with ctx, and returns its exit status.
func runCommand(ctx context.Context, argv, env []string) (int, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.Exited() {
		return exit.ExitCode(), nil
	}
	return 0, err
}
