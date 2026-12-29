// SPDX-License-Identifier: Apache-2.0

// Package runner is the controller's internal seam between its core (the backend pool, the queue)
// and whatever runs one agent session. The core builds a Session, hands it to a Runner, and
// decides fallback, retry and failure class from the typed classes below, never from error text.
// A runner owns its process, its environment and the classification of its own failures.
//
// This is not the public agent-runner contract (ADR-0051: a process contract, a session spec in and
// a usage stream out), and a provider never imports it: the runner kind `agent` (package
// runner/agent) turns a Session into that contract's spec and launches the provider's body. The
// seam may change without a contract version as long as the spec and the stream do not (ADR-0051
// decision 5). Its other implementations are the generic subprocess runner (runner/exec) and the
// in-process fake (runnertest), both kept for the core's tests.
package runner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Runner runs one agent session to completion. Cancelling ctx must stop the whole session (its
// process tree, for a subprocess runner) before Run returns: the controller releases a backend's
// capacity only once Run has returned. Run returns a non-nil *Result whenever it can, on failure
// too, since a failed session's usage report and stderr matter.
type Runner interface {
	Run(ctx context.Context, s Session) (*Result, error)
}

// The lanes a session runs in.
const (
	LaneReal   = "real"
	LaneShadow = "shadow"
)

// Session is everything one attempt needs. The pool fills Target and Limits per attempt (each
// local backend, a fallback, the cloud leg) and UsagePath per leg.
type Session struct {
	RunID    string
	AgentKey string
	Lane     string // LaneReal or LaneShadow; "" = unspecified
	Prompt   string
	// Toolsets are the lane's toolsets, opaque to the core.
	Toolsets []string
	// Servers, when non-nil, are the job's rendered MCP server grants (grants.Catalog.Render):
	// the runner gives the session exactly these servers. nil means the runner's own default
	// server set for Target.Home; an empty, non-nil map means none.
	Servers   map[string]Server
	Target    Target
	UsagePath string // where the runner writes the usage report; "" = none
	// ReportPath is where the runner copies the report file the session left
	// ($HNX_RUN_DIR/report.json, ADR-0068 decision 6); "" = nowhere. A runner removes what is
	// there before it starts, so the file is its own session's.
	ReportPath string
	Limits     Limits
	// GatewayTag is the tag every model request of the session carries to the gateway
	// (inference.GatewayTag), so the gateway's usage records join the job's. "" = untagged. How
	// a runner passes it to its harness is the runner's business; it travels here, as a field,
	// never in ctx.
	GatewayTag string
	// Trace is the run's W3C traceparent (ADR-0047 decision 1), which every model call and every
	// call to a local MCP server carries. "" = none minted: ADR-0047's step 6 mints and stores
	// it; until then a runner that must send one starts a fresh trace for the session.
	Trace string
	// RunTokens are the names of the run tokens the controller issued for this run (the
	// contract's credential names, RunTokenGateway and RunTokenBroker), never their values: a
	// runner obtains each value from the controller's own token source and hands it to the session
	// as a credential file, never in the session's argv, environment or spec.
	RunTokens []string
	// Credentials are the names of the credential files the session reads (ADR-0051 decision 8),
	// never values: CredentialGatewayKey for the profile's gateway key, whose value the runner's
	// launcher holds (a deploy-sealed credential, or the development launcher's key file).
	Credentials []string
	// Budgets are the run's budgets, as data (ADR-0047 decision 6): the gateway and the broker
	// enforce them, and the session reports a refusal (BudgetExhausted). Zero is no budget.
	Budgets Budgets
	// Purpose marks a memory pass (ADR-0050): a runner refuses one with a toolset or a server.
	// It is never part of a session's spec.
	Purpose string
	// Pack is the run's recorded pack, whose text Prompt is (ADR-0068 decision 13); nil unless the
	// runner's provider claims contract 1.1 and the pack can be handed over.
	Pack *PackInput
}

// PackInput is a recorded pack as a session may read it: its digest and pack.json's bytes.
type PackInput struct {
	ID   string
	Data []byte
}

// The contract's credential names (ADR-0051 decision 8): the files a session finds under its
// $CREDENTIALS_DIRECTORY, under every launcher.
const (
	CredentialGatewayKey = "gateway-key"
	RunTokenGateway      = "run-token-gateway"
	RunTokenBroker       = "run-token-broker"
)

// Budgets are one run's budgets (ADR-0047 decision 6). A zero field is no budget of that kind.
type Budgets struct {
	InputTokens  int64
	OutputTokens int64
	ToolCalls    int64
	CostUSD      float64
}

// IsZero reports whether b sets no budget.
func (b Budgets) IsZero() bool { return b == Budgets{} }

// Server is one rendered MCP server grant, in no runner's format.
type Server struct {
	// Kind is the catalog kind the server was rendered from (the contract's grants file names it).
	Kind    string
	Command string
	Args    []string
	Env     map[string]string // nil when empty
	Timeout int               // seconds; 0 = the runner's default
	// URL, when set, makes this a network server (streamable HTTP at that URL): it has no Command,
	// Args or Env. Addresses are the addresses the catalog declares for it, the only ones a
	// confined run may reach it at (ADR-0051 decision 7): never empty for a network server.
	URL       string       `json:",omitempty"`
	Addresses []netip.Addr `json:",omitempty"`
	// Tools are the names of the server's tools as the catalog lists them, to name a run's tool
	// calls by (ADR-0047 step 8). No runner is given them.
	Tools []string `json:"-"`
}

// Target is where the session runs.
type Target struct {
	Backend string // the pool's backend name
	Cloud   bool   // the cloud leg
	// Home is the backend's runner configuration reference (backends.*.home), opaque to the core.
	Home string
	// Endpoint is the host:port the session's model connections go to, which progress liveness
	// watches; ProbeURLs are the backend's load and progress probes.
	Endpoint  string
	ProbeURLs []string
}

// Limits bound the session.
type Limits struct {
	Timeout      time.Duration // the attempt's ceiling; 0 = none beyond ctx
	StallTimeout time.Duration // 0 = no stall detection
	MaxTurns     int           // 0 = no turn cap
	Liveness     string        // "", "cpu" or "progress"
}

// Result is what one session produced.
type Result struct {
	Response  string
	Usage     map[string]any // the decoded usage report (tokens, calls, model, ...)
	SessionID string         // the runner's own session id, when it reports one
	ExitCode  int
	Stderr    string // bounded; captured on every exit, a clean one included
}

// Class is a failure class the core decides on (fallback, retry, the job's failure class). A
// Class is also an error value, so errors.Is(err, Stalled) reports whether err carries it.
//
// One edge: a bare Internal wrapped with %w matches errors.Is(err, Internal) by plain equality
// (a Class is a comparable value), while an *Error never matches Internal. "No class" is
// ClassOf(err) == Internal, never errors.Is(err, Internal).
type Class int

const (
	// Internal is no class the core acts on.
	Internal Class = iota
	// BackendFault: this attempt failed in a way attributable to its backend (a connection or
	// timeout signature, the backend busy past the interlock wait), so the pool tries the next
	// backend, then the cloud leg. It is a classification of one attempt from what that attempt
	// saw, made by the runner (or by the pool for its interlock wait). It is not the pool's
	// verdict that the backend is down: only a health probe the pool runs itself confirms an
	// outage (the pool's own unreachable error, package backends), and the pool marks a backend
	// unhealthy on that confirmation alone, never on a BackendFault.
	BackendFault
	// ContextExceeded: the backend had no room for this call; a backend with a larger window, or
	// the cloud leg, may.
	ContextExceeded
	// ToolCallParse: the backend's tool-call parser rejected a generated call; worth one retry on
	// the same backend.
	ToolCallParse
	// Stalled: the session made no progress for the stall timeout.
	Stalled
	// TimeoutCeiling: the attempt's ceiling fired on a session still making progress.
	TimeoutCeiling
	// TurnCap: the turn cap fired; a runaway, never retried.
	TurnCap
	// TurnFailed: the session ran and its turn failed.
	TurnFailed
	// KilledByController: the controller's own context ended the session (a cancel, a deadline).
	KilledByController
	// KilledExternally: a signal the controller did not send ended the session.
	KilledExternally
	// ConcurrencyLimited: the gateway refused a model call because its backend was at the cap
	// the gateway enforces for it (a 429 concurrency_limited). It is a wait, not a fault: the pool
	// asks the same backend again after a pause, never marks it down, and never falls over to
	// another backend or to the cloud for it.
	ConcurrencyLimited
	// BudgetExhausted: the gateway or the broker refused the session because a budget of the
	// run was spent (ADR-0047 decision 7), and the session said so in its usage stream. A
	// spent budget is a decision, never a fault: never retried, moved or re-run on the cloud.
	BudgetExhausted
	// ResourceLimit: the session passed a resource bound its launcher enforces (the kernel's
	// OOM kill of its unit, its usage stream past max_usage_bytes; ADR-0051 decision 10). Never
	// from a signal kill or an exit status. Never retried, moved or re-run on the cloud: a run
	// under raised limits is a new submit with the new profile revision.
	ResourceLimit
)

var classNames = [...]string{
	Internal:           "internal",
	BackendFault:       "backend-fault",
	ContextExceeded:    "context-exceeded",
	ToolCallParse:      "tool-call-parse",
	Stalled:            "stalled",
	TimeoutCeiling:     "timeout-ceiling",
	TurnCap:            "turn-cap",
	TurnFailed:         "turn-failed",
	KilledByController: "killed-by-controller",
	KilledExternally:   "killed-externally",
	ConcurrencyLimited: "concurrency-limited",
	BudgetExhausted:    "budget-exhausted",
	ResourceLimit:      "resource-limit",
}

func (c Class) String() string {
	if c >= 0 && int(c) < len(classNames) {
		return classNames[c]
	}
	return fmt.Sprintf("class(%d)", int(c))
}

// ParseClass is the class whose name (String) is name, for a site's configuration; false for an
// unknown name.
func ParseClass(name string) (Class, bool) {
	for c, n := range classNames {
		if n == name {
			return Class(c), true
		}
	}
	return Internal, false
}

// Error makes a Class an errors.Is target.
func (c Class) Error() string { return "runner: " + c.String() }

// Error is a classified runner failure. Its text is exactly Err's, so classifying never changes
// what is logged or stored. One failure may carry several classes (one *Error wrapping another):
// errors.Is finds each, and ClassOf returns the first in pre-order.
type Error struct {
	Class Class
	Err   error
	// Absent marks a failure whose output suggests nothing was serving the backend (a refused
	// connection, a proxy answering for a stopped engine). It is a hint, not a verdict: the text
	// may quote the model's own output, so the pool confirms with its own probe before acting.
	Absent bool
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// Is matches a Class target equal to e.Class (never Internal), and the Absent hint.
func (e *Error) Is(target error) bool {
	if c, ok := target.(Class); ok {
		return c == e.Class && e.Class != Internal
	}
	return target == errAbsent && e.Absent
}

// Wrap returns err classified as c; nil for a nil err.
func Wrap(c Class, err error) error {
	if err == nil {
		return nil
	}
	return &Error{Class: c, Err: err}
}

// MarkAbsent returns err carrying the Absent hint; nil for a nil err.
func MarkAbsent(err error) error {
	if err == nil {
		return nil
	}
	return &Error{Class: Internal, Err: err, Absent: true}
}

var errAbsent = errors.New("runner: backend absent")

// LooksAbsent reports whether any error in err's tree carries the Absent hint.
func LooksAbsent(err error) bool { return err != nil && errors.Is(err, errAbsent) }

// ClassOf returns the first class in err's tree, walked in pre-order (each error before what it
// wraps, a joined error's branches left to right: the order errors.Is and errors.As walk). A
// class is a classified *Error or a bare Class value (fmt.Errorf("...: %w", runner.Stalled)).
// Internal when there is none.
func ClassOf(err error) Class {
	if err == nil {
		return Internal
	}
	switch e := err.(type) {
	case *Error:
		if e.Class != Internal {
			return e.Class
		}
	case Class:
		if e != Internal {
			return e
		}
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		return ClassOf(u.Unwrap())
	case interface{ Unwrap() []error }:
		for _, w := range u.Unwrap() {
			if c := ClassOf(w); c != Internal {
				return c
			}
		}
	}
	return Internal
}

// AnswerChecker is an optional Runner capability: it judges a session that exited cleanly by its
// answer, and returns a classified error when the answer is a failure report (a context window
// exhausted, a tool-call parser rejection) rather than output. The pool applies it to local
// attempts, where such a failure moves the job to another backend or to the cloud leg.
type AnswerChecker interface {
	CheckAnswer(response string) error
}

// NoTools is a profile's toolsets entry for an agent that has none (a probe, a plain question).
// The scheduler refuses a real-lane run with no toolsets, which catches a profile that forgot
// them; naming NoTools says it is deliberate. The agent runner sends the runtime a session with
// no toolsets and no servers (it is no toolset's name), and refuses it beside any other entry.
const NoTools = "no-tools"

// SplitToolsets turns a profile's comma-separated toolsets into Session.Toolsets.
func SplitToolsets(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// JoinToolsets is SplitToolsets' exact inverse.
func JoinToolsets(ts []string) string { return strings.Join(ts, ",") }

// The usage report's tool-call entries (ADR-0047 decision 3): the keys, and the most a report
// lists. Each entry is the runtime's own claim; the queue checks it again before it keeps it.
const (
	UsageToolEntries        = "tool_entries"
	UsageToolEntriesLeftOut = "tool_entries_left_out"
	// UsageToolEntriesLowerBound, true, says that more were left out than the count says.
	UsageToolEntriesLowerBound = "tool_entries_lower_bound"
	MaxToolEntries             = 200
)
