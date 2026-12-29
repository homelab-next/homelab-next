// SPDX-License-Identifier: Apache-2.0

package gateway

// The prompt check (ADR-0061 decisions 4 to 9): a call to a role that leaves the lab has its text
// checked after TLP admission and before anything is sent. The rule is internal/promptegress; this
// file takes a request body apart into what it reads and acts on the verdict.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/homelab-next/homelab-next/orchestrator/internal/promptegress"
)

// DefaultPromptCheckTimeout bounds one prompt check; over it the call is refused. It is above what
// the largest body the gateway accepts takes when a site raises max_bytes that far (about 8 s).
const DefaultPromptCheckTimeout = 30 * time.Second

// promptDecision is the check's answer on one call: what to log, and the release to use before
// the call may be sent.
type promptDecision struct {
	verdict promptegress.Verdict
	release *promptegress.Release
	ignored string
}

// checkPrompt judges cl's body. It refuses nothing itself.
func (s *Server) checkPrompt(ctx context.Context, cl *call) promptDecision {
	ctx, cancel := context.WithTimeout(ctx, s.promptTimeout)
	defer cancel()
	st := s.prompt
	var p promptegress.Prompt
	if len(cl.data) > st.MaxBytes {
		// not read at all: the rule calls it unscannable
		p = promptegress.Prompt{Document: cl.data}
	} else {
		p = readPrompt(ctx, cl.kind, cl.raw, cl.data)
	}
	d := promptDecision{verdict: st.CheckPrompt(ctx, p)}
	if d.verdict.Verdict == promptegress.Refused && d.verdict.Releasable {
		d.release, d.ignored = st.Find(d.verdict.SHA256)
	}
	return d
}

// promptRefused is the caller's answer: class names and the digest, never what was found.
func (s *Server) promptRefused(v promptegress.Verdict) *apiError {
	msg := "prompt check refused this request (" + strings.Join(v.ClassNames(), ", ") + "): nothing was sent. "
	switch {
	case !v.Releasable:
		msg += "It cannot be released; its digest is " + v.SHA256
	case s.prompt.Releases():
		msg += "An operator can release this request once, by the digest " + v.SHA256
	default:
		msg += "Its digest is " + v.SHA256
	}
	return &apiError{status: http.StatusForbidden, message: msg, typ: "permission_error", code: "prompt_refused"}
}

// logPrompt writes the one record of a decision: names, counts, a digest and a size.
func (s *Server) logPrompt(cl *call, d promptDecision, verdict string, extra ...any) {
	v := d.verdict
	args := []any{"request_id", cl.id, "caller", cl.caller.alias(), "role", cl.alias, "verdict", verdict,
		"classes", v.Summary(), "sha256", v.SHA256, "size", v.Size, "checked", v.Checked,
		"mode", s.prompt.Mode, "rule_version", promptegress.RuleVersion}
	if d.ignored != "" {
		args = append(args, "release_ignored", d.ignored)
	}
	if verdict == promptegress.Allowed {
		s.log.Info("prompt check", append(args, extra...)...)
		return
	}
	s.log.Warn("prompt check", append(args, extra...)...)
}

// refusePrompt holds a refused call for an operator, records it, counts it and answers.
func (s *Server) refusePrompt(cl *call, d promptDecision) *apiError {
	var extra []any
	if d.verdict.Releasable && s.prompt.HoldDir != "" {
		extra = []any{"held", s.prompt.Hold(cl.data, d.verdict.ClassNames())}
	}
	s.logPrompt(cl, d, promptegress.Refused, extra...)
	s.counters.promptRefused(cl.alias)
	return s.promptRefused(d.verdict)
}

// ------------------------------------------------------------------ reading a body

// maxPromptDepth bounds the nesting read; a deeper body is not read whole and is refused.
const maxPromptDepth = 64

// textParts are the message content part types the check can read; any other (an image, audio, a
// file) is content it cannot look into.
var textParts = map[string]bool{"text": true, "input_text": true, "refusal": true}

// protocolWords are role and type values that name a shape and carry no text of the caller's.
var protocolWords = map[string]map[string]bool{
	"role": {"system": true, "developer": true, "user": true, "assistant": true, "tool": true, "function": true},
	"type": {"text": true, "function": true, "object": true, "string": true, "integer": true, "number": true,
		"boolean": true, "array": true, "null": true, "custom": true},
}

var (
	errPromptShape = errors.New("the body cannot be read whole")
	errPromptTime  = errors.New("time limit")
)

type promptReader struct {
	ctx          context.Context
	kind         string
	text, fields strings.Builder
	decoded      strings.Builder // strings out of JSON that a value holds
	unreadable   bool            // content that is not text
	n            int
}

// readPrompt takes apart the body as it will be sent (data; raw is what the caller posted, the
// same bytes except on the Messages route). Every name and every value goes into Fields, and every
// string value into Text too, but the role alias and the protocol's own words.
func readPrompt(ctx context.Context, kind string, raw, data []byte) (p promptegress.Prompt) {
	p.Document = data
	if !utf8.Valid(raw) || !utf8.Valid(data) || loneSurrogate(raw) || loneSurrogate(data) {
		p.Unread = promptegress.Unscannable
		return p
	}
	r := &promptReader{ctx: ctx, kind: kind}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	err := r.value(dec, "", nil, 0, true)
	if err == nil {
		if _, more := dec.Token(); !errors.Is(more, io.EOF) {
			err = errPromptShape
		}
	}
	if err != nil {
		// a duplicate key, a body too deep, or one that did not parse; or the time ran out, which
		// CheckPrompt sees in ctx and calls an error
		p.Unread = promptegress.CallShape
		return p
	}
	p.Text, p.Fields = r.text.String(), r.fields.String()
	p.Also = joinedReadings(data)
	if r.decoded.Len() > 0 {
		p.Also = append(p.Also, r.decoded.String())
	}
	if r.unreadable {
		p.Unread = promptegress.Unscannable
	}
	return p
}

// joinedReadings are the message texts as they can reach a model: the parts of one message and the
// merged turns of one role run together, and the system texts joined. Only what a join changed is
// returned. toAnthropic's joins are partJoin and systemJoin.
func joinedReadings(data []byte) []string {
	var body struct {
		Messages []map[string]json.RawMessage `json:"messages"`
	}
	if json.Unmarshal(data, &body) != nil {
		return nil // not a chat: nothing is joined
	}
	var turns, turn strings.Builder
	var system []string
	last, pieces, systemParts := "", 0, 0
	flush := func() {
		if pieces > 1 {
			turns.WriteString(turn.String())
			turns.WriteByte('\n')
		}
		turn.Reset()
		pieces = 0
	}
	for _, m := range body.Messages {
		var role string
		_ = json.Unmarshal(m["role"], &role)
		text, n := joinedContent(m["content"])
		if role == "system" || role == "developer" {
			system = append(system, text)
			systemParts += n
			continue
		}
		if role != last {
			flush()
			last = role
		} else if turn.Len() > 0 {
			turn.WriteString(partJoin)
		}
		turn.WriteString(text)
		pieces += n
	}
	flush()
	var out []string
	if turns.Len() > 0 {
		out = append(out, turns.String())
	}
	if len(system) > 1 || systemParts > 1 {
		out = append(out, strings.Join(system, systemJoin), strings.Join(system, partJoin))
	}
	return out
}

// joinedContent is a message's content as one text, and the number of pieces it was in.
func joinedContent(raw json.RawMessage) (string, int) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, 1
	}
	var parts []struct {
		Text    string `json:"text"`
		Refusal string `json:"refusal"`
	}
	if json.Unmarshal(raw, &parts) != nil {
		return "", 0
	}
	texts := make([]string, 0, len(parts))
	for _, p := range parts {
		texts = append(texts, p.Text+p.Refusal)
	}
	return strings.Join(texts, partJoin), len(parts)
}

// value reads the next value. name is its key ("" in a list), path the keys above it. forwarded
// says the value is part of the body itself and not JSON read out of a string.
func (r *promptReader) value(dec *json.Decoder, name string, path []string, depth int, forwarded bool) error {
	if r.n++; r.n%4096 == 0 && r.ctx.Err() != nil {
		return errPromptTime
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch t := tok.(type) {
	case json.Delim:
		if depth >= maxPromptDepth {
			return errPromptShape
		}
		if name != "" {
			path = append(path, name)
		}
		if t == '[' {
			for dec.More() {
				if err := r.value(dec, "", path, depth+1, forwarded); err != nil {
					return err
				}
			}
		} else if err := r.object(dec, path, depth+1, forwarded); err != nil {
			return err
		}
		_, err = dec.Token()
		return err
	case string:
		r.str(t, name, path, depth, forwarded)
	case json.Number:
		if forwarded && r.kind == "embedding" && (name == "input" || len(path) > 0 && path[0] == "input") {
			r.unreadable = true // token ids are text the check cannot read
		}
		r.line(name, t.String(), false)
	case bool:
		r.line(name, strconv.FormatBool(t), false)
	case nil:
		r.line(name, "null", false)
	}
	return nil
}

func (r *promptReader) object(dec *json.Decoder, path []string, depth int, forwarded bool) error {
	seen := map[string]bool{}
	// a part of a message's content: messages > content > this object
	part := forwarded && len(path) == 2 && path[0] == "messages" && path[1] == "content"
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		k, _ := kt.(string)
		// an upstream could read the other of two equal keys: the check must see what it sees
		if forwarded && seen[k] {
			return errPromptShape
		}
		seen[k] = true
		// every name on a line of its own, whatever its value is
		r.fields.WriteString(k + "\n")
		if part && k == "type" {
			var typ string
			if err := dec.Decode(&typ); err != nil || !textParts[typ] {
				r.unreadable = true
			}
			r.line(k, typ, true)
			continue
		}
		if err := r.value(dec, k, path, depth, forwarded); err != nil {
			return err
		}
	}
	if part && !seen["type"] {
		r.unreadable = true
	}
	return nil
}

func (r *promptReader) str(v, name string, path []string, depth int, forwarded bool) {
	r.line(name, v, true)
	if !forwarded {
		r.decoded.WriteString(v)
		r.decoded.WriteByte('\n')
	}
	if forwarded {
		top := len(path) == 0
		switch {
		case top && name == "model", protocolWords[name][v]:
		default:
			r.text.WriteString(v)
			r.text.WriteByte('\n')
		}
		if strings.HasPrefix(v, "data:") && strings.Contains(v, ";base64,") {
			r.unreadable = true
		}
	}
	// JSON held in a string (a tool call's arguments) is read too, so its escapes hide nothing
	t := strings.TrimSpace(v)
	if depth < maxPromptDepth && len(t) > 1 && (t[0] == '{' || t[0] == '[') && json.Valid([]byte(t)) {
		dec := json.NewDecoder(strings.NewReader(t))
		dec.UseNumber()
		if err := r.value(dec, "", nil, depth+1, false); err != nil {
			r.unreadable = true
		}
	}
}

var quoteEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// line writes one value into Fields, with its name when it has one, so "password" and its value are
// seen together. A string under a name of a secret is quoted: it is a literal, whatever it says.
func (r *promptReader) line(name, v string, str bool) {
	if name != "" && !strings.ContainsAny(v, "\r\n") {
		r.fields.WriteString(name + ": ")
		if str && promptegress.NamesSecret(name) {
			v = `"` + quoteEscaper.Replace(v) + `"`
		}
	}
	r.fields.WriteString(v)
	r.fields.WriteByte('\n')
}

// loneSurrogate says whether a JSON text escapes half of a surrogate pair: a decoder reads it as
// another character, so the check would not see what is sent.
func loneSurrogate(d []byte) bool {
	unit := func(i int) (uint64, bool) {
		if i+6 > len(d) || d[i] != '\\' || d[i+1] != 'u' {
			return 0, false
		}
		n, err := strconv.ParseUint(string(d[i+2:i+6]), 16, 16)
		return n, err == nil
	}
	for i := bytes.IndexByte(d, '\\'); i >= 0 && i < len(d); {
		n, ok := unit(i)
		switch {
		case ok && n >= 0xD800 && n < 0xDC00:
			if low, ok := unit(i + 6); !ok || low < 0xDC00 || low > 0xDFFF {
				return true
			}
			i += 12
		case ok && n >= 0xDC00 && n <= 0xDFFF:
			return true
		default:
			i += 2 // the backslash and the character it escapes
		}
		if i >= len(d) {
			break
		}
		next := bytes.IndexByte(d[i:], '\\')
		if next < 0 {
			break
		}
		i += next
	}
	return false
}
