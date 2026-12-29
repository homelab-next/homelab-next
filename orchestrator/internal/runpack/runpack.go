// SPDX-License-Identifier: Apache-2.0

// Package runpack has a run's pack built by the helper `hnx agent run pack` (ADR-0068 decisions 2
// to 5): it writes the request, starts the helper, waits no longer than its limit, and reads what
// the helper stored without trusting it. It assembles nothing and knows none of the pack's rules.
//
// Whatever the helper, its files or its launcher do, Pack returns within the limit, with a pack
// or with one of the Notices; never with an error that could stop a run.
package runpack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/prompt"
	"github.com/homelab-next/homelab-next/orchestrator/internal/safefs"
	"github.com/homelab-next/homelab-next/orchestrator/internal/trace"
)

// Why a dispatch has no pack (ADR-0068 decision 5): the closed list of a job's pack_notice.
const (
	UnitFailed = "unit-failed"
	Timeout    = "timeout"
	Deferred   = "deferred"
	Profile    = "profile"
	DenyFile   = "deny-file"
	Grants     = "grants"
	OverBound  = "over-bound"
	Mismatch   = "mismatch"
)

// MaxRequestBytes is the most a service manager hands a unit as a credential.
const MaxRequestBytes = 1 << 20

// helperFailures are the classes the helper itself may write into a failed result.
var helperFailures = []string{Deferred, Profile, DenyFile, Grants, OverBound, Mismatch}

// PurposeConsolidate is the purpose of a memory pass.
const PurposeConsolidate = "consolidate"

// ExitFailedResult is the helper's exit status after it wrote a failed result; 0 is a ready one.
const ExitFailedResult = 3

// ErrTimeout is a Launch whose helper was ended by a time limit of the launcher's own.
var ErrTimeout = errors.New("runpack: the helper's time limit ended it")

const (
	resultFile = "result.json"
	promptFile = "prompt"
	packFile   = "pack.json"
	// maxHandedBytes bounds the prompt and pack.json together: a service manager holds all
	// credentials of a unit to MaxRequestBytes, and the run has others.
	maxHandedBytes = MaxRequestBytes - 64<<10
	// maxResultBytes bounds result.json: 64 toolsets and 64 servers are far below it.
	maxResultBytes = 256 << 10
)

var (
	runIDRe  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Request is the helper's input (schema agent/run_pack_request).
type Request struct {
	RunID    string    `json:"run_id"`
	AgentKey string    `json:"agent_key"`
	Lane     string    `json:"lane"`
	Purpose  string    `json:"purpose,omitempty"`
	TraceID  string    `json:"trace_id"`
	Grants   GrantSet  `json:"grants"`
	Dispatch *Dispatch `json:"dispatch,omitempty"`
	// Runs are a memory pass's job rows: the finished runs of AgentKey, oldest first.
	Runs []Run `json:"runs,omitempty"`
}

// Run is one finished job row, as the helper reads it.
type Run struct {
	RunID      string `json:"run_id"`
	SessionID  string `json:"session_id"`
	State      string `json:"state"`
	Shadow     bool   `json:"shadow"`
	FinishedAt string `json:"finished_at"`
}

// Budgets are a memory pass's budgets as result.json names them; convertible to profile.Budgets.
type Budgets struct {
	MaxInputTokens  int64    `json:"max_input_tokens"`
	MaxOutputTokens int64    `json:"max_output_tokens"`
	MaxRuntimeS     int64    `json:"max_runtime_s"`
	MaxToolCalls    *int64   `json:"max_tool_calls"`
	MaxCostUSD      *float64 `json:"max_cost_usd"`
	WrapUpCalls     *int64   `json:"wrap_up_calls"`
	WrapUpTools     []string `json:"wrap_up_tools"`
}

// maxRuntimeS is the profile's own bound on max_runtime_s.
const maxRuntimeS = 1_000_000_000

func (b *Budgets) valid() bool {
	return b != nil && b.MaxToolCalls != nil && b.MaxRuntimeS <= maxRuntimeS &&
		trace.ValidBudgets(profile.Budgets(*b).Token())
}

// GrantSet is the toolsets and MCP servers of a run.
type GrantSet struct {
	Toolsets []string `json:"toolsets"`
	Servers  []Server `json:"servers"`
}

// Server is one MCP server's id and kind.
type Server struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

// Dispatch is the controller's own text for the run.
type Dispatch struct {
	Text   string `json:"text"`
	SHA256 string `json:"sha256"`
	// Parts cut Text into the pack's sections; none = Text is one section.
	Parts []Part `json:"parts,omitempty"`
}

// Part is one part of Text: its name, its length in bytes and the records it shows.
type Part struct {
	Name  string        `json:"name"`
	Bytes int           `json:"bytes"`
	Items []prompt.Item `json:"items,omitempty"`
}

// DispatchOf is text as a request's dispatch, cut into parts when there are any.
func DispatchOf(text string, parts []prompt.Part) *Dispatch {
	d := &Dispatch{Text: text, SHA256: Digest(text)}
	for _, p := range parts {
		d.Parts = append(d.Parts, Part{Name: p.Name, Bytes: len(p.Text), Items: p.Items})
	}
	return d
}

// Digest is a text's digest in the records' form.
func Digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// result is result.json (schema agent/run_pack_result). A failed one has run_id, status and
// failure; the rest is a ready one's.
type result struct {
	RunID          string    `json:"run_id"`
	Status         string    `json:"status"`
	Failure        string    `json:"failure"`
	DispatchSHA256 string    `json:"dispatch_sha256"`
	PackID         string    `json:"pack_id"`
	PromptSHA256   string    `json:"prompt_sha256"`
	Grants         *GrantSet `json:"grants"`
	Pass           *struct {
		Budgets *Budgets `json:"budgets"`
	} `json:"pass"`
}

// Pack is a stored pack as the controller hands it over.
type Pack struct {
	// ID is the pack's digest; Prompt the bytes of its text.
	ID, Prompt string
	// Data is pack.json's bytes, when the builder reads it (WithPack) and it can be handed over.
	Data []byte
	// Grants are what the run may be dispatched with, as the pack records them: the caller holds
	// them to what it rendered itself.
	Grants GrantSet
	// Budgets are a memory pass's, in place of the profile's; nil for an ordinary run.
	Budgets *profile.Budgets
}

// Launch runs the helper once for runID, on the request at requestPath, until it ends or ctx does,
// and returns its exit status. It must stop the helper when ctx ends.
type Launch func(ctx context.Context, runID, requestPath string) (int, error)

// Builder has packs built.
type Builder struct {
	// RecordsDir is the run records directory the helper writes and Pack reads.
	RecordsDir string
	// RequestDir holds each request while its helper runs, <run id>, 0600.
	RequestDir string
	// Limit bounds one Pack, whatever happens.
	Limit  time.Duration
	Launch Launch
	// WithPack also reads pack.json, for a provider that claims agent-runner 1.1.
	WithPack bool
	// Logf receives why a pack was not taken; nil = none. It is never given a text of a job's.
	Logf func(format string, args ...any)

	// write stores a request's bytes; a test's seam for a full disk, nil = the file's own Write.
	write func(*os.File, []byte) error
}

type outcome struct {
	pack   *Pack
	notice string
}

// Pack has the pack of req built and reads it. Exactly one of the two results is set, unless
// parent was cancelled meanwhile: a cancelled run has neither a pack nor a notice.
func (b *Builder) Pack(parent context.Context, req Request) (*Pack, string) {
	ctx, cancel := context.WithTimeout(parent, b.Limit)
	defer cancel()
	done := make(chan outcome, 1)
	// on its own goroutine: a launcher or a filesystem that hangs holds it, never the run
	go func() {
		p, notice := b.build(ctx, req)
		done <- outcome{p, notice}
	}()
	var o outcome
	select {
	case o = <-done:
	case <-ctx.Done():
		o = outcome{nil, Timeout}
	}
	switch {
	case errors.Is(parent.Err(), context.Canceled):
		return nil, ""
	case o.notice == Timeout:
		b.logf("runpack: run=%s no pack within %s", req.RunID, b.Limit)
	}
	return o.pack, o.notice
}

func (b *Builder) logf(format string, args ...any) {
	if b.Logf != nil {
		b.Logf(format, args...)
	}
}

func (b *Builder) build(ctx context.Context, req Request) (*Pack, string) {
	fail := func(notice string, err error) (*Pack, string) {
		b.logf("runpack: run=%s %s: %v", req.RunID, notice, err)
		return nil, notice
	}
	if !runIDRe.MatchString(req.RunID) {
		return fail(UnitFailed, errors.New("the run id is not 32 lower-case hex digits"))
	}
	data, err := encode(req)
	switch {
	case err != nil:
		return fail(UnitFailed, fmt.Errorf("the request: %w", err))
	case len(data) > MaxRequestBytes:
		return fail(OverBound, fmt.Errorf("the request is %d bytes, more than a unit takes", len(data)))
	}
	path := filepath.Join(b.RequestDir, req.RunID)
	// before the first byte: a write that fails part way leaves nothing either
	defer os.Remove(path)
	if err := b.writeRequest(path, data); err != nil {
		return fail(UnitFailed, fmt.Errorf("the request: %w", err))
	}
	status, err := b.Launch(ctx, req.RunID, path)
	switch {
	case errors.Is(err, ErrTimeout) || ctx.Err() != nil:
		return fail(Timeout, errors.New("the helper did not end in time"))
	case err != nil:
		return fail(UnitFailed, err)
	case status != 0 && status != ExitFailedResult:
		return fail(UnitFailed, fmt.Errorf("the helper's exit status is %d", status))
	}
	// the helper ended well: only now is what lies in the folder looked at, and it must still
	// answer this request (an earlier dispatch of this run leaves a folder of the same name)
	fs := safefs.FS{Root: b.RecordsDir, Label: "run records"}
	raw, err := fs.ReadFile(req.RunID+"/"+resultFile, maxResultBytes)
	if err != nil {
		return fail(Mismatch, err)
	}
	var r result
	if err := json.Unmarshal(raw, &r); err != nil || r.RunID != req.RunID {
		return fail(Mismatch, errors.New("result.json is not this run's result"))
	}
	if status == ExitFailedResult {
		if r.Status != "failed" || !slices.Contains(helperFailures, r.Failure) {
			return fail(Mismatch, errors.New("result.json is no failed result"))
		}
		// the constant, never the file's own bytes, goes on
		return fail(helperFailures[slices.Index(helperFailures, r.Failure)], errors.New("the helper built no pack"))
	}
	switch {
	case r.Status != "ready" || !digestRe.MatchString(r.PackID) || r.Grants == nil:
		return fail(Mismatch, errors.New("result.json is no ready result"))
	case req.Dispatch != nil && r.DispatchSHA256 != req.Dispatch.SHA256:
		return fail(Mismatch, errors.New("result.json answers another dispatch"))
	}
	text, err := fs.ReadFile(req.RunID+"/"+promptFile, prompt.MaxPromptBytes)
	switch {
	case errors.Is(err, safefs.ErrTooLarge):
		return fail(OverBound, err)
	case err != nil:
		return fail(Mismatch, err)
	}
	if len(text) == 0 || !utf8.Valid(text) || Digest(string(text)) != r.PromptSHA256 {
		return fail(Mismatch, errors.New("the prompt does not have the digest the result names"))
	}
	pack := &Pack{ID: r.PackID, Prompt: string(text), Grants: *r.Grants}
	if req.Purpose == PurposeConsolidate {
		if r.Pass == nil || !r.Pass.Budgets.valid() {
			return fail(Mismatch, errors.New("result.json of a memory pass has no budgets a run can have"))
		}
		b := profile.Budgets(*r.Pass.Budgets)
		pack.Budgets = &b
	}
	if b.WithPack {
		pack.Data = b.packInput(fs, req.RunID, pack)
	}
	return pack, ""
}

// packInput is pack.json's bytes, whose digest is the pack's id, or nil when they cannot be handed
// to the session: the run then has the pack's text as its prompt all the same.
func (b *Builder) packInput(fs safefs.FS, runID string, pack *Pack) []byte {
	data, err := fs.ReadFile(runID+"/"+packFile, int64(max(maxHandedBytes-len(pack.Prompt), 0)))
	var doc struct {
		Text string `json:"text"`
	}
	switch {
	case errors.Is(err, safefs.ErrTooLarge):
		b.logf("runpack: run=%s the pack is too large to hand to the session; it gets the prompt alone", runID)
	case err != nil || Digest(string(data)) != pack.ID || json.Unmarshal(data, &doc) != nil || doc.Text != pack.Prompt:
		b.logf("runpack: run=%s pack.json is not the prompt's pack; the session gets the prompt alone", runID)
	default:
		return data
	}
	return nil
}

// RequestBytes is how long req is as the helper gets it, 0 when it cannot be written: more than
// MaxRequestBytes is over-bound.
func RequestBytes(req Request) int {
	data, err := encode(req)
	if err != nil {
		return 0
	}
	return len(data)
}

// encode is req as the helper reads it: <, > and & stay themselves, so the text is no longer in
// the request than it is.
func encode(req Request) ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	err := enc.Encode(req)
	return out.Bytes(), err
}

// writeRequest replaces path with data, the controller's own 0600 file.
func (b *Builder) writeRequest(path string, data []byte) error {
	if err := os.MkdirAll(b.RequestDir, 0o700); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	write := b.write
	if write == nil {
		write = func(f *os.File, data []byte) error { _, err := f.Write(data); return err }
	}
	err = write(f, data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Sweep removes the requests a controller that ended mid-build left, by their run ids.
func (b *Builder) Sweep() {
	entries, err := os.ReadDir(b.RequestDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if runIDRe.MatchString(e.Name()) {
			_ = os.Remove(filepath.Join(b.RequestDir, e.Name()))
		}
	}
}

// Command is the development launcher's Launch: argv, the records directory and the request, run
// as the controller's own user. It isolates nothing (ADR-0051 decision 9 keeps it from
// production). env is all the helper is given of an environment.
func Command(argv []string, recordsDir string, env []string) Launch {
	return func(ctx context.Context, _, requestPath string) (int, error) {
		args := append(slices.Clone(argv[1:]), "--records", recordsDir, requestPath)
		return runCommand(ctx, append([]string{argv[0]}, args...), env)
	}
}

// Option is the value of name in argv, given as "name value" or "name=value"; "" when it is not.
func Option(argv []string, name string) string {
	for i, a := range argv {
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v
		}
		if a == name && i+1 < len(argv) {
			return argv[i+1]
		}
	}
	return ""
}
