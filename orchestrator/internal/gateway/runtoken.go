// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"cmp"
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/trace"
)

// Run-token admission (ADR-0047 decisions 2, 3 and 5). A key with a run_binding of required or
// optional is held to the token of a run, checked after authentication and before the in-flight
// cap and the body. A key without one (and the admin and telemetry keys) is not looked at: its
// calls, headers and records are what they are without run tokens at all. Neither the token nor
// its claims go into a log, an error, a record or an upstream request (the run's budget limits
// are named to the run itself, runbudget.go).

// The values of a key's run_binding.
const (
	bindingRequired = "required"
	bindingOptional = "optional"
	bindingNone     = "none"
)

// The refusals of decision 5. The code is repeated in the message, which is all a Messages
// caller's error envelope keeps.
var (
	errRunRequired = &apiError{status: http.StatusUnauthorized, typ: "authentication_error",
		code: "run_token_required", message: "run_token_required: this key's calls carry a run token in " + trace.RunTokenHeader}
	errRunInvalid = &apiError{status: http.StatusUnauthorized, typ: "authentication_error",
		code: "run_token_invalid", message: "run_token_invalid: the run token does not verify or has expired"}
	errRunMismatch = &apiError{status: http.StatusForbidden, typ: "permission_error",
		code: "run_token_mismatch", message: "run_token_mismatch: the run token is for another key or another trace"}
)

// runTrace is the trace of one call on a bound key: what its usage record says, and for a
// verified one the traceparent a local deployment is sent. TraceID and ParentSpanID are the
// caller's and SpanID is the gateway's own; all three are empty when the caller gave none.
type runTrace struct {
	TraceID, ParentSpanID, SpanID string
	Flags                         byte
	Verified                      bool
	// what a verified token says of the run's budget (runbudget.go)
	Budgets trace.Budgets
	Expires time.Time
}

// traceparent is the gateway's own, for a verified trace; "" otherwise.
func (t *runTrace) traceparent() string {
	if t == nil || !t.Verified {
		return ""
	}
	v, err := trace.MakeTraceparent(t.TraceID, t.SpanID, t.Flags)
	if err != nil {
		return ""
	}
	return v
}

// admitRun judges the run token of a call by c. It returns nil and no refusal for a caller that
// is not bound to run tokens.
func (s *Server) admitRun(c *caller, h http.Header) (*runTrace, *apiError) {
	if c.kind != callerKey {
		return nil, nil
	}
	binding := c.key.binding()
	if binding == bindingNone {
		return nil, nil
	}
	now := s.now()
	var parent trace.Traceparent
	if values := h.Values(trace.Header); len(values) == 1 {
		// a value that does not parse is no trace: a token then matches none
		parent, _ = trace.ParseTraceparent(values[0])
	}
	t := &runTrace{TraceID: parent.TraceID, ParentSpanID: parent.SpanID, Flags: parent.Flags}
	// Values, not Get: an empty header is a token (a bad one), not an absent one
	switch tokens := h.Values(trace.RunTokenHeader); {
	case len(tokens) == 0:
		if binding == bindingRequired || s.cfg.bindingDue(now) {
			return nil, errRunRequired
		}
	case len(tokens) > 1:
		return nil, errRunInvalid
	default:
		claims, err := trace.VerifyRunToken(tokens[0], trace.Verification{Keys: s.secrets.runKeys,
			Audience: trace.AudienceGateway, Now: now, TraceID: parent.TraceID, KeyAlias: c.key.Alias})
		if err != nil {
			var refusal *trace.Error
			if errors.As(err, &refusal) && refusal.Mismatch() {
				return nil, errRunMismatch
			}
			return nil, errRunInvalid
		}
		t.Verified = true
		t.Budgets, t.Expires = claims.Budgets, time.Unix(claims.Expires, 0)
	}
	if t.TraceID != "" {
		// a failed read of the random source leaves the call without a span, never refused
		t.SpanID, _ = trace.NewSpanID(rand.Reader)
	}
	return t, nil
}

// bindingDue: the date from which no bound key is served without a token has come.
func (c *Config) bindingDue(now time.Time) bool {
	return !c.requiredFrom.IsZero() && !now.Before(c.requiredFrom)
}

// refusalKind is what one line of the refusal log is about. Keys are the configured ones and the
// codes are three, so a refusalLog stays small.
type refusalKind struct{ key, code string }

type refusalCount struct {
	n      int
	logged time.Time
}

type refusalLine struct {
	refusalKind
	n int
}

// refusalLog counts refusals by key and code and hands each count out at most once a second, so
// that a flood of them is a line a second for each.
type refusalLog struct {
	mu    sync.Mutex
	kinds map[refusalKind]*refusalCount
}

// count counts one refusal and returns the lines that are due: of this kind and of any other
// with refusals still to be told, so the end of a burst comes out with the next refusal.
func (l *refusalLog) count(now time.Time, kind refusalKind) []refusalLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.kinds == nil {
		l.kinds = map[refusalKind]*refusalCount{}
	}
	if l.kinds[kind] == nil {
		l.kinds[kind] = &refusalCount{}
	}
	l.kinds[kind].n++
	return l.take(func(c *refusalCount) bool { return now.Sub(c.logged) >= time.Second }, now)
}

// rest returns everything not yet told, for a shutdown.
func (l *refusalLog) rest() []refusalLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.take(func(*refusalCount) bool { return true }, time.Time{})
}

// take is called with mu held.
func (l *refusalLog) take(due func(*refusalCount) bool, now time.Time) []refusalLine {
	var out []refusalLine
	for kind, c := range l.kinds {
		if c.n > 0 && due(c) {
			out = append(out, refusalLine{kind, c.n})
			c.n, c.logged = 0, now
		}
	}
	slices.SortFunc(out, func(a, b refusalLine) int {
		return cmp.Or(cmp.Compare(a.key, b.key), cmp.Compare(a.code, b.code))
	})
	return out
}

func (s *Server) logRunRefusals(lines []refusalLine) {
	for _, l := range lines {
		// the key and the code only: never the header
		s.log.Warn("calls refused: run token", "key", l.key, "code", l.code, "refused", l.n)
	}
}

func (s *Server) logRunsFull(lines []refusalLine) {
	for _, l := range lines {
		s.log.Warn("calls refused: the run budget store is full", "key", l.key, "code", l.code, "refused", l.n)
	}
}

// LogPendingRefusals writes the run refusals counted and not yet logged; for a shutdown.
func (s *Server) LogPendingRefusals() {
	s.logRunRefusals(s.runRefusals.rest())
	s.logRunsFull(s.runsFull.rest())
	s.logFleetRefusals(s.fleetRefusals.rest())
}

// admitRunOrRefuse is admitRun with the refusal written and logged.
func (s *Server) admitRunOrRefuse(w http.ResponseWriter, r *http.Request, c *caller) (*runTrace, bool) {
	t, refusal := s.admitRun(c, r.Header)
	if refusal == nil {
		return t, true
	}
	s.logRunRefusals(s.runRefusals.count(s.now(), refusalKind{c.alias(), refusal.code}))
	refusal.write(w)
	return nil, false
}
