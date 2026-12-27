// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"crypto/rand"
	"errors"
	"net/http"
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

// refusalLog counts refusals and hands the count out at most once a second, so that a flood of
// them is one log line a second.
type refusalLog struct {
	mu     sync.Mutex
	n      int
	logged time.Time
}

func (l *refusalLog) count(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.n++
	if now.Sub(l.logged) < time.Second {
		return 0
	}
	n := l.n
	l.n, l.logged = 0, now
	return n
}

// admitRunOrRefuse is admitRun with the refusal written and logged.
func (s *Server) admitRunOrRefuse(w http.ResponseWriter, r *http.Request, c *caller) (*runTrace, bool) {
	t, refusal := s.admitRun(c, r.Header)
	if refusal == nil {
		return t, true
	}
	if n := s.runRefusals.count(time.Now()); n > 0 {
		// the key and the code only: never the header
		s.log.Warn("calls refused: run token", "key", c.alias(), "code", refusal.code, "refused", n)
	}
	refusal.write(w)
	return nil, false
}
