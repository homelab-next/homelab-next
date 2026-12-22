// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// What the gateway keeps of an upstream's error reply (ADR-0038 d4, amended): the caller still
// never receives the upstream's body, but the operator can see why a call was refused. Two things
// come out of a 4xx or 5xx reply:
//
//   - a summary for the usage record and the log: the reply's error fields only (type, code, param
//     and message, as an OpenAI-shaped or a plain {"error": "..."} / {"detail": "..."} reply names
//     them), never the raw body and never a field the gateway did not look for. The text is
//     printable, one line, with anything shaped like a credential, a URL or a long opaque run
//     removed, and at most maxExcerptBytes long; a reply that is not JSON is recorded as its size.
//   - for the caller, only the identifiers type, code and param, and only when each is a short token
//     of [A-Za-z0-9_.-]: a field name or an enumerated reason, never free text (so a request
//     parameter's *value* the backend quotes does not reach the caller through it).
//
// The prompt and the reply are not in the usage record (docs/gateway.md); an upstream's message can
// quote a request parameter's value, which is why the excerpt is bounded and scrubbed, and why it
// lives in the operator's usage record and log, not in what the caller gets.
const (
	maxErrBodyBytes = 4 << 10
	maxExcerptBytes = 240
)

var (
	identRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	bearerRe  = regexp.MustCompile(`(?i)\b(bearer|basic|token)\s+\S+`)
	urlRe     = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://\S+`)
	opaqueRe  = regexp.MustCompile(`[A-Za-z0-9+/=_-]{24,}`)
	spacesRe  = regexp.MustCompile(`\s+`)
	keyAssign = regexp.MustCompile(`(?i)\b(api[_-]?key|authorization|secret|password|token)\b\s*[:=]\s*\S+`)
	// contextRe is how the backends word "the request does not fit the model's window" in the
	// message of a 400, when they give no code of their own for it.
	contextRe = regexp.MustCompile(`(?i)maximum context length|exceeds? (the )?(available )?context (size|window)|` +
		`leaves no room to answer in the context|prompt is too long: [0-9]+ tokens|longer than the maximum model length`)
)

// upstreamError is the part of an upstream error reply the gateway keeps.
type upstreamError struct {
	typ, code, param, message string
	nonJSON                   bool
	size                      int
}

// readUpstreamError reads at most maxErrBodyBytes of an upstream's error reply and picks out its
// error fields. It never returns the body.
func readUpstreamError(r io.Reader) upstreamError {
	raw, _ := io.ReadAll(io.LimitReader(r, maxErrBodyBytes+1))
	u := upstreamError{size: len(raw)}
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		u.nonJSON = true
		return u
	}
	obj := doc
	if e, ok := doc["error"]; ok {
		var inner map[string]json.RawMessage
		if json.Unmarshal(e, &inner) == nil && inner != nil {
			obj = inner
		} else if s := jsonText(e); s != "" {
			u.message = s
			return u
		}
	}
	u.typ, u.code, u.param = jsonText(obj["type"]), jsonText(obj["code"]), jsonText(obj["param"])
	u.message = jsonText(obj["message"])
	if u.message == "" {
		u.message = jsonText(obj["detail"])
	}
	return u
}

// contextExceeded reports whether the reply says the request does not fit the model's context
// window: OpenAI's code, llama.cpp's type, or else the wording of the message. A wording that is
// not known here stays upstream_rejected.
func (u upstreamError) contextExceeded() bool {
	return u.code == codeContextExceeded || u.typ == "exceed_context_size_error" || contextRe.MatchString(u.message)
}

// jsonText is a JSON string or number as text; anything else (an object, an array, null) is "".
func jsonText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String()
	}
	return ""
}

// identifiers is the caller-safe part: ", type X, code Y, param Z" for each of the three that is a
// short token, "" when none is.
func (u upstreamError) identifiers() string {
	var parts []string
	for _, f := range [...]struct{ name, v string }{{"type", u.typ}, {"code", u.code}, {"param", u.param}} {
		if identRe.MatchString(f.v) {
			parts = append(parts, f.name+" "+f.v)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return ", " + strings.Join(parts, ", ")
}

// excerpt is the bounded, scrubbed summary for the usage record and the log. secrets are literal
// values (the upstream key) removed wherever they occur.
func (u upstreamError) excerpt(secrets ...string) string {
	if u.nonJSON {
		return fmt.Sprintf("the reply is not JSON (%d bytes)", min(u.size, maxErrBodyBytes))
	}
	var parts []string
	for _, f := range [...]struct{ name, v string }{{"type", u.typ}, {"code", u.code}, {"param", u.param}} {
		if f.v != "" {
			parts = append(parts, f.name+"="+scrub(f.v, 48, secrets))
		}
	}
	if u.message != "" {
		parts = append(parts, "message="+scrub(u.message, maxExcerptBytes, secrets))
	}
	if len(parts) == 0 {
		return "the reply names no error"
	}
	return clip(strings.Join(parts, " "), maxExcerptBytes)
}

// scrub is s as one printable line without credentials, URLs or long opaque runs, cut to n bytes.
func scrub(s string, n int, secrets []string) string {
	for _, k := range secrets {
		if len(k) >= 8 {
			s = strings.ReplaceAll(s, k, "[redacted]")
		}
	}
	s = strings.Map(func(r rune) rune {
		switch {
		case r == utf8.RuneError, unicode.IsControl(r) && !unicode.IsSpace(r):
			return -1
		case !unicode.IsPrint(r) && !unicode.IsSpace(r):
			return ' '
		}
		return r
	}, s)
	s = keyAssign.ReplaceAllString(s, "[redacted]")
	s = bearerRe.ReplaceAllString(s, "[redacted]")
	s = urlRe.ReplaceAllString(s, "[url]")
	s = opaqueRe.ReplaceAllString(s, "[redacted]")
	s = strings.TrimSpace(spacesRe.ReplaceAllString(s, " "))
	return clip(s, n)
}

// clip cuts s to at most n bytes on a rune boundary, marking the cut.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - len("...")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
