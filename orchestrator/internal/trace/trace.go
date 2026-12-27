// SPDX-License-Identifier: Apache-2.0

// Package trace reads and writes the two things that tie a run's parts
// together (ADR-0047 decisions 1 to 6): the W3C traceparent a run travels
// with, and the run token that binds a trace and a budget to a run.
//
// It is a second implementation beside homelabnext/orchestration/trace.py.
// The two are held to the same answers by
// conformance/fixtures/trace_context_vectors.json and run_token_vectors.json.
//
// Nothing here reads a clock or a random source of its own, and no error holds
// a key, a token or a claim.
//
// What keeps a Key and Claims out of output:
//
//   - A Key is covered everywhere: fmt, log/slog and encoding/json, also
//     inside another type's private field, because its bytes sit behind a
//     function.
//   - Claims, *Claims and any slice, map or exported field holding them are
//     covered: fmt (every verb), log/slog and encoding/json show only
//     "trace.Claims(redacted)".
//   - Claims held by value in another type's private field are NOT covered
//     when fmt walks that type (%v and %+v, and so slog's text handler): fmt
//     calls no method there. A private *Claims prints as an address.
//   - A claim taken out of Claims (a field, the Budgets) is an ordinary value
//     and is NOT covered.
package trace

import (
	"encoding/hex"
	"io"
	"strings"
)

// Header is the header, and the MCP _meta key, that carries the trace.
const Header = "traceparent"

// Code is a refusal's stable name, the one the shared vectors use.
type Code string

// The refusals.
const (
	CodeMalformed     Code = "malformed"
	CodeUnknownVer    Code = "unknown-version"
	CodeZeroTraceID   Code = "zero-trace-id"
	CodeZeroSpanID    Code = "zero-span-id"
	CodeNotCanonical  Code = "not-canonical"
	CodeBadClaims     Code = "bad-claims"
	CodeUnknownKID    Code = "unknown-kid"
	CodeBadMAC        Code = "bad-mac"
	CodeExpired       Code = "expired"
	CodeNotYetValid   Code = "not-yet-valid"
	CodeWrongAudience Code = "wrong-audience"
	CodeWrongKeyAlias Code = "wrong-key-alias"
	CodeWrongProfile  Code = "wrong-profile"
	CodeWrongTrace    Code = "wrong-trace"
	// CodeBadRandom is a random source that gave an all-zero id.
	CodeBadRandom Code = "bad-random"
	// CodeTooLong is a token that would be longer than MaxTokenChars.
	CodeTooLong Code = "too-long"
)

// Error is a refusal. It holds the code and nothing of what was refused.
type Error struct{ Code Code }

func (e *Error) Error() string { return "trace: " + string(e.Code) }

// Mismatch reports a genuine token used where it does not belong, which is
// answered 403. Every other refusal of a token is answered 401.
func (e *Error) Mismatch() bool {
	return e.Code == CodeWrongKeyAlias || e.Code == CodeWrongProfile || e.Code == CodeWrongTrace
}

func refuse(c Code) error { return &Error{Code: c} }

// The sizes of a traceparent: "00-" trace id "-" span id "-" flags.
const (
	traceIDChars     = 32
	spanIDChars      = 16
	traceparentChars = 2 + 1 + traceIDChars + 1 + spanIDChars + 1 + 2
)

// Traceparent is one hop's view of a run's trace.
type Traceparent struct {
	TraceID string
	SpanID  string
	Flags   byte
}

// ParseTraceparent reads a version 00 traceparent, and nothing around it:
// lower-case hex, the exact lengths, no all-zero id. A value of the same
// shape with another version is unknown-version, whatever its fields hold.
func ParseTraceparent(value string) (Traceparent, error) {
	const spanAt, flagsAt = 3 + traceIDChars + 1, 3 + traceIDChars + 1 + spanIDChars + 1
	if len(value) != traceparentChars || !ascii([]byte(value)) || strings.Count(value, "-") != 3 ||
		value[2] != '-' || value[spanAt-1] != '-' || value[flagsAt-1] != '-' {
		return Traceparent{}, refuse(CodeMalformed)
	}
	version, traceID := value[:2], value[3:spanAt-1]
	spanID, flags := value[spanAt:flagsAt-1], value[flagsAt:]
	switch {
	case version != "00":
		return Traceparent{}, refuse(CodeUnknownVer)
	case !lowerHex(traceID) || !lowerHex(spanID) || !lowerHex(flags):
		return Traceparent{}, refuse(CodeMalformed)
	case allZero(traceID):
		return Traceparent{}, refuse(CodeZeroTraceID)
	case allZero(spanID):
		return Traceparent{}, refuse(CodeZeroSpanID)
	}
	return Traceparent{TraceID: traceID, SpanID: spanID, Flags: hexNibble(flags[0])<<4 | hexNibble(flags[1])}, nil
}

// MakeTraceparent writes a traceparent that ParseTraceparent accepts, or
// refuses the ids.
func MakeTraceparent(traceID, spanID string, flags byte) (string, error) {
	switch {
	case len(traceID) != traceIDChars || !lowerHex(traceID):
		return "", refuse(CodeMalformed)
	case len(spanID) != spanIDChars || !lowerHex(spanID):
		return "", refuse(CodeMalformed)
	case allZero(traceID):
		return "", refuse(CodeZeroTraceID)
	case allZero(spanID):
		return "", refuse(CodeZeroSpanID)
	}
	return "00-" + traceID + "-" + spanID + "-" + string([]byte{hexDigits[flags>>4], hexDigits[flags&0x0f]}), nil
}

// NewTraceID reads a new trace id from random, which in a running program is
// crypto/rand.Reader.
func NewTraceID(random io.Reader) (string, error) { return newID(random, traceIDChars/2) }

// NewSpanID reads a new span id from random.
func NewSpanID(random io.Reader) (string, error) { return newID(random, spanIDChars/2) }

func newID(random io.Reader, size int) (string, error) {
	raw := make([]byte, size)
	if _, err := io.ReadFull(random, raw); err != nil {
		return "", err
	}
	id := hex.EncodeToString(raw)
	if allZero(id) {
		return "", refuse(CodeBadRandom)
	}
	return id, nil
}

const hexDigits = "0123456789abcdef"

func lowerHex(s string) bool {
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func hexNibble(c byte) byte {
	if c <= '9' {
		return c - '0'
	}
	return c - 'a' + 10
}

func allZero(s string) bool {
	for i := range len(s) {
		if s[i] != '0' {
			return false
		}
	}
	return true
}
