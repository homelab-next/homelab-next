// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/gatewaytag"
	"github.com/homelab-next/homelab-next/orchestrator/internal/promptegress"
)

// call is one model request on its way through admission and routing.
type call struct {
	id           string
	start        time.Time
	caller       *caller
	kind         string // chat, embedding or decision
	alias        string // the requested role alias: every reply's model
	role         *Role
	body         map[string]json.RawMessage
	stream       bool
	includeUsage bool
	tlpFields    []string
	tag          *string
	bodyBytes    int // the request body's size: the input estimate (ADR-0038 R16)
	// raw is the body as posted and data as it will be sent (the same bytes but on the Messages
	// route), before masking: what the prompt check reads. Set for a role that leaves the lab only.
	raw, data   []byte
	ctx         context.Context // the caller's request
	res         *Reservation    // what admission reserved on the limit windows
	refused     bool            // refused at admission (scope, TLP, limit): an aggregated record
	called      bool            // a request was sent to some deployment
	unsupported *apiError       // the first deployment that could not take the request said why
	urlParts    *string         // urlPart, computed once
	discarded   []spent         // attempts whose 2xx reply the gateway threw away
	// wrongModel is the deployment whose reply named another model (the last such), and
	// otherFailure says an attempt failed for another reason (replymodel.go)
	wrongModel   string
	otherFailure bool
	masked       int       // credential values masked in the request body (never the values)
	run          *runTrace // the call\'s trace on a key bound to run tokens, else nil
	toolCalls    int       // the tool calls the reply emitted

	// the run budget of a verified trace (runbudget.go): all zero for any other call
	runs      *runBudgets
	hold      *runHold
	remaining string   // HeaderBudgetRemaining's value
	price     float64  // the cost per 1000 tokens of the role being tried
	emitted   int      // the tool calls the reply emitted
	names     []string // their names, of a reply served in wrap-up
	violation bool     // a wrap-up reply broke its bounds

	stopped bool        // the fleet stop came: nothing more is sent upstream for this call
	trip    *TripFields // what the honeytoken check found (honeytoken.go), else nil

	// outcome, for the usage record
	status     int
	errorCode  string
	upstreamEr string // the upstream's error summary, when its refusal or failed stream was the answer
	budgetHeld bool   // errorCode is a run budget held by calls in flight
	streamEr   string // the last attempt's empty stream: the reason on the record if nothing served
	servedRole string
	deployment string
	usage      tokenUsage
	ttft       *time.Duration
	fallbacks  int
	lengthStop string // the record's length_stop
	budget     *int   // the record's thinking_budget_tokens
	tlp        *TLPRecord
	mark       *answerMark // when the reply began to be complete (watermark.go)
}

// spent is what one discarded attempt is charged.
type spent struct {
	role   string
	tokens int
}

// tokenUsage is what a reply reported (or, estimated, what the gateway counted).
type tokenUsage struct {
	input, output *int
	cacheRead     *int // nil: the upstream reported no cache figure (ADR-0038 d6)
	estimated     bool
	partial       bool // not the reply's last count: a run is charged what it reserved, or more
}

func (u tokenUsage) total() int {
	n := 0
	if u.input != nil {
		n += *u.input
	}
	if u.output != nil {
		n += *u.output
	}
	return n
}

// modelCall runs the contract's evaluation order (ADR-0038 d4): auth and the run token (both done by
// the caller, ADR-0047 decision 5), body and exact
// model (400), key scope (403), TLP (403), the prompt check on a role that leaves the lab (403,
// ADR-0061), key then role limit (429), routing. Every decision
// past the 400 step writes one usage record (ADR-0038 d6).
func (s *Server) modelCall(w http.ResponseWriter, r *http.Request, c *caller, kind string, run *runTrace) {
	s.modelCallWith(w, r, c, kind, run, nil)
}

// modelCallWith is modelCall for a route whose body is in another protocol: xlate, when not nil,
// turns the body as read into the OpenAI body the rest of the call reads (the Messages route).
func (s *Server) modelCallWith(w http.ResponseWriter, r *http.Request, c *caller, kind string, run *runTrace, xlate func([]byte) ([]byte, *apiError)) {
	// the request body's memory is taken from the shared budget before it is read, and given back
	// when the call ends: a body is held for the whole call, and 256 callers at the body cap
	// would otherwise hold more than the container has
	want := r.ContentLength
	if want < 0 || want > MaxBodyBytes {
		want = MaxBodyBytes
	}
	if want *= bodyMemFactor; !s.bodies.take(c.alias(), want) {
		errBodiesOverloaded.write(w)
		return
	}
	defer s.bodies.give(c.alias(), want)
	cl, apiErr := s.parseCall(w, r, c, kind, xlate)
	if apiErr != nil {
		apiErr.write(w)
		return
	}
	w.Header().Set("X-Request-Id", cl.id)
	cl.run = run
	if run != nil && run.Verified {
		cl.runs = s.runs
		w.Header().Set(HeaderBudgetRemaining, s.runs.remaining(run))
	}
	cl.mark = &answerMark{now: s.now}
	if dw := deadlineWriterOf(w); dw != nil {
		dw.mark = cl.mark
	}
	s.open.add(cl.mark)
	// the reply is complete on the wire before the call is recorded: it never waits on the log
	defer func() {
		defer s.open.remove(cl.mark) // only once its record is queued
		_ = http.NewResponseController(w).Flush()
		s.record(cl)
	}()
	cl.ctx = r.Context()
	err := s.admit(cl)
	if cl.remaining != "" {
		w.Header().Set(HeaderBudgetRemaining, cl.remaining)
	}
	if err != nil {
		cl.status, cl.errorCode, cl.refused, cl.budgetHeld = err.status, err.code, true, err.held
		err.write(w)
		return
	}
	s.route(w, r, cl)
}

// parseCall is the 400 step: the body is a JSON object whose model names a role of this kind
// byte for byte, stream is a boolean, and X-HNX-Tag (optional, one field) is a tag.
func (s *Server) parseCall(w http.ResponseWriter, r *http.Request, c *caller, kind string, xlate func([]byte) ([]byte, *apiError)) (*call, *apiError) {
	body, raw, data, apiErr := readBody(w, r, xlate)
	size := len(data)
	if apiErr != nil {
		return nil, apiErr
	}
	var model string
	if raw, ok := body["model"]; !ok || json.Unmarshal(raw, &model) != nil || model == "" {
		return nil, badRequest("invalid_request", "the body needs a string model")
	}
	role := s.cfg.Roles[model]
	if role == nil {
		return nil, modelNotFound()
	}
	if role.Kind != kind {
		return nil, badRequest("wrong_model_kind", "role "+model+" is a "+role.Kind+" role, not "+kind)
	}
	// every message the call carries is masked here, once, before admission and routing read the body
	// and before any deployment is sent it (PRJ-083): the one point the Chat, Embeddings, decision and
	// Messages routes all pass
	masked, apiErr := s.maskBody(body)
	if apiErr != nil {
		return nil, apiErr
	}
	cl := &call{id: newRequestID(), start: s.now(), caller: c, kind: kind, alias: model, role: role,
		body: body, bodyBytes: size, tlpFields: r.Header.Values("X-HNX-TLP"), masked: masked}
	if role.LeavesLab {
		cl.raw, cl.data = raw, data
	}
	if masked > 0 {
		// the count only, never a value
		s.log.Info("credentials masked", "request_id", cl.id, "caller", c.alias(), "model", model, "masked", masked)
	}
	if kind == "decision" {
		// the one thing the gateway reads of a decision body: questions is the object the
		// backend answers from (it forwards the rest as given)
		if q, ok := body["questions"]; !ok || !isJSONObject(q) {
			return nil, badRequest("invalid_request", "the body needs a questions object")
		}
	}
	if kind == "chat" {
		if raw, ok := body["stream"]; ok && json.Unmarshal(raw, &cl.stream) != nil {
			return nil, badRequest("invalid_request", "stream must be a boolean")
		}
		var opts struct {
			IncludeUsage bool `json:"include_usage"`
		}
		if raw, ok := body["stream_options"]; ok && json.Unmarshal(raw, &opts) == nil {
			cl.includeUsage = opts.IncludeUsage
		}
		// what admission reserves is read from these: anything but a plain integer is refused,
		// never read as 0 or truncated
		for _, f := range []struct {
			name string
			min  int64
		}{{"n", 1}, {"max_tokens", 0}, {"max_completion_tokens", 0}} {
			raw, ok := body[f.name]
			if !ok || string(raw) == "null" {
				continue
			}
			if _, ok := jsonInt(raw, f.min); !ok {
				return nil, badRequest("invalid_request", fmt.Sprintf("%s must be a JSON integer >= %d", f.name, f.min))
			}
		}
	}
	switch tags := r.Header.Values(gatewaytag.Header); {
	case len(tags) > 1:
		return nil, badRequest("invalid_tag", gatewaytag.Header+" is given more than once")
	case len(tags) == 1 && !gatewaytag.Valid(tags[0]):
		return nil, badRequest("invalid_tag", gatewaytag.Header+" is not a gateway tag")
	case len(tags) == 1:
		cl.tag = &tags[0]
	}
	return cl, nil
}

// admit applies scope, TLP, the honeytoken check, the prompt check, the run budget and limits, in that order; only a
// request that passes all of them is counted. The run budget is before the key's and role's
// limits, so that a spent budget is a 403 and never their 429 (ADR-0047 decision 13). A TLP or prompt refusal of the requested role is final: it never leads to
// a fallback (ADR-0038 d5, ADR-0061 d6).
func (s *Server) admit(cl *call) *apiError {
	c, role := cl.caller, cl.role
	switch {
	case c.kind == callerTelemetry:
		return errNoModel
	case c.kind == callerKey && !c.key.Allows(cl.alias):
		return modelNotAllowed(cl.alias)
	}
	a := s.tlpAdmit(cl, role)
	cl.tlp = &TLPRecord{Label: a.Label.String(), Ceiling: role.ceiling.String(),
		LeavesLab: role.LeavesLab, Allowed: a.Allowed, Reason: a.Reason}
	// one scan of a call that would leave the lab, refused by its label or not: a decoy sent with
	// no label, or a red one, is as moved as any
	if role.LeavesLab && s.honey != nil {
		cl.trip = s.scanHoneytokens(cl)
	}
	if !a.Allowed {
		return tlpRefused(cl.alias, a, role.ceiling)
	}
	if cl.trip != nil {
		// the answer is, byte for byte, a TLP refusal of this call: nothing tells the caller
		// which of its strings is a decoy. Only the record says
		return tlpRefused(cl.alias, Admission{Label: Red, Reason: ReasonAbove}, role.ceiling)
	}
	var check *promptDecision
	if role.LeavesLab {
		d := s.checkPrompt(cl.ctx, cl)
		if d.verdict.Verdict == promptegress.Refused && d.release == nil {
			return s.refusePrompt(cl, d)
		}
		check = &d
	}
	// the prompt check above takes a while: a stop that came since the request arrived refuses it
	// before it spends a release, a reservation or a count
	if !s.fleetAdmits(c) {
		return errFleetStopped
	}
	in, out := s.estimateParts(cl, role)
	est := in + out
	if cl.runs != nil {
		per := s.price(cl.alias)
		var choices int64 // of a chat call that names no output limit
		if asked, n := askedOutput(cl.body); asked <= 0 && cl.kind == "chat" {
			choices = n
		}
		hold, remaining, refusal := cl.runs.admit(cl.run, in, out, choices, per, offersTools(cl.body))
		cl.remaining = remaining
		if refusal != nil {
			if refusal == errRunBudgetsFull {
				s.logRunsFull(s.runsFull.count(s.now(), refusalKind{cl.keyAlias(), refusal.code}))
			}
			return refusal
		}
		cl.hold = hold
	}
	// a refusal from here on takes the run's reservation back
	admitted := false
	defer func() {
		if !admitted && cl.hold != nil {
			cl.runs.release(cl.hold)
			cl.hold = nil
		}
	}()
	if scope, limit, over := s.limits.Exceeds(cl.keyAlias(), cl.alias, est); over {
		return reservationTooLarge(scope, limit, cl.alias, est)
	}
	res, scope, after, ok := s.limits.Admit(cl.keyAlias(), cl.alias, est)
	if !ok {
		return rateLimited(scope, after)
	}
	if check != nil {
		// a release is used only by a call that is about to be sent, and by one call only
		switch {
		case check.release == nil:
			s.logPrompt(cl, *check, check.verdict.Verdict)
		case check.release.Spend():
			s.logPrompt(cl, *check, promptegress.Allowed, "release_id", check.release.ID, "released_by", check.release.By)
		default:
			s.limits.Cancel(res)
			check.ignored = "no-marker"
			return s.refusePrompt(cl, *check)
		}
		cl.raw, cl.data = nil, nil
	}
	cl.res = res
	admitted = true
	if cl.hold != nil && cl.kind == "chat" { // only a chat request offers tools
		shapeTools(cl.body, cl.hold)
		if n := cl.hold.maxTokens; n > 0 && !cl.windowEndsBefore(role, n) {
			setMaxTokens(cl.body, n)
		}
	}
	return nil
}

// price is the role's cost per 1000 tokens, 0 when it has none.
func (s *Server) price(role string) float64 {
	if r := s.cfg.Roles[role]; r != nil && r.CostPer1KTokens != nil {
		return *r.CostPer1KTokens
	}
	return 0
}

// wrapping: the call is served in wrap-up, so its reply's tool names are read.
func (cl *call) wrapping() bool { return cl.hold != nil && cl.hold.wrap }

// replying settles the call's run budget on the reply u, whose tool calls are cl.emitted: each
// relay calls it before it sends the last of the reply, so that the run's next call is judged on
// what this one spent (runHold.charged).
func (cl *call) replying(u tokenUsage) {
	h := cl.hold
	if h == nil {
		return
	}
	in, out := h.charge(u)
	if cl.runs.settle(h, spendOf(in, out, cl.price), cl.emitted, cl.names) {
		cl.violation = true
	}
}

// unserved takes back the run's reservation before a reply that spends nothing is written.
func (cl *call) unserved() {
	if cl.hold != nil {
		cl.runs.release(cl.hold)
	}
}

// isJSONObject: raw is a JSON object.
func isJSONObject(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return strings.HasPrefix(s, "{")
}

// jsonInt reads raw as a JSON integer (digits only: no fraction, no exponent) of at least min
// that fits an int64.
func jsonInt(raw json.RawMessage, min int64) (int64, bool) {
	s := strings.TrimSpace(string(raw))
	digits := strings.TrimPrefix(s, "-")
	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	return v, err == nil && v >= min
}

// maxEstimate caps one reservation, so that an absurd max_tokens or n cannot overflow.
const maxEstimate = 1 << 40

// estimate is what admission reserves on the token and cost windows for a call to role (ADR-0038 R16):
// the output it may produce (max_completion_tokens or max_tokens, else the role's
// max_context_tokens, else the configured default; times n) plus its input, estimated from the
// body size. An embedding or decision call produces no output tokens: its estimate is its input.
func (s *Server) estimate(cl *call, role *Role) int {
	in, out := s.estimateParts(cl, role)
	return in + out
}

// estimateParts is estimate as its input and its output, which together are at most maxEstimate.
func (s *Server) estimateParts(cl *call, role *Role) (int, int) {
	in := int64(estimateTokens(cl.bodyBytes))
	if cl.kind == "embedding" || cl.kind == "decision" {
		// a decision answers with probabilities, not text: like an embedding, its estimate is its input
		return int(min(in, maxEstimate)), 0
	}
	out, n := askedOutput(cl.body)
	if out <= 0 {
		out = int64(s.reserveTokens)
		if role.MaxContextTokens != nil {
			out = int64(*role.MaxContextTokens)
		}
	}
	out = min(out, maxEstimate)
	in = min(in, maxEstimate)
	if out > (maxEstimate-in)/n {
		return int(in), int(maxEstimate - in)
	}
	return int(in), int(out * n)
}

// attemptParts is what an attempt on role is estimated to use: estimateParts, and for a call whose
// output the run's budget clamped no more output than was reserved, whether the limit was sent or
// not (windowEndsBefore).
func (s *Server) attemptParts(cl *call, role *Role) (int, int) {
	in, out := s.estimateParts(cl, role)
	if cl.hold != nil && cl.hold.maxTokens > 0 {
		out = min(out, int(cl.hold.asked.out))
	}
	return in, out
}

// askedOutput is the output limit the request names, 0 when it names none, and its choices.
func askedOutput(body map[string]json.RawMessage) (out, n int64) {
	for _, f := range []string{"max_completion_tokens", "max_tokens"} {
		var v int64
		if raw, ok := body[f]; ok && json.Unmarshal(raw, &v) == nil && v > out {
			out = v
		}
	}
	n = 1
	if raw, ok := body["n"]; ok && json.Unmarshal(raw, &n) == nil && n > 1 {
		return out, min(n, maxEstimate)
	}
	return out, 1
}

// setMaxTokens sends n as the request's one output limit, in whatever case it was not given.
func setMaxTokens(body map[string]json.RawMessage, n int64) {
	for k := range body {
		if strings.EqualFold(k, "max_tokens") || strings.EqualFold(k, "max_completion_tokens") {
			delete(body, k)
		}
	}
	body["max_tokens"] = mustJSON(n)
}

// urlPartTypes are content part types that name something a backend fetches.
var urlPartTypes = map[string]bool{"image_url": true, "audio_url": true, "video_url": true}

// urlPart names the first thing in the request body that carries a URL, or "" when there is
// none: a key named url or *_url at any depth (top-level fields, messages in any shape, an
// embedding's input, extra fields alike), or a part of type image_url, audio_url or video_url.
// A local backend could fetch any of them from inside the lab.
func (cl *call) urlPart() string {
	if cl.urlParts != nil {
		return *cl.urlParts
	}
	found := ""
	for _, k := range sortedKeys(cl.body) {
		if k == "url" || strings.HasSuffix(k, "_url") {
			found = k
			break
		}
		raw := cl.body[k]
		if k == "tools" || k == "functions" {
			// the schema exemption needs the tree, so this one is decoded (bounded)
			found = toolsURLPart(raw)
		} else {
			found = streamURLPart(raw)
		}
		if found != "" {
			break
		}
	}
	cl.urlParts = &found
	return found
}

// maxToolsDecodeBytes bounds the tools / functions value that is decoded into a tree (every other
// field is scanned as a stream). A larger one is treated as carrying a URL: only a local backend
// asks, and refusing is the safe answer to a request the gateway will not fully read.
const maxToolsDecodeBytes = 1 << 20

// maxScanDepth bounds the nesting streamURLPart follows; a deeper value is treated as carrying a URL.
const maxScanDepth = 256

// toolsURLPart is the URL scan of a tools / functions value. A value that does not decode, or is
// too large to, fails closed (a URL is assumed), never open.
func toolsURLPart(raw json.RawMessage) string {
	if len(raw) > maxToolsDecodeBytes {
		return "(undecodable)"
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return "(undecodable)"
	}
	return findURLPart(withoutToolSchemas(v))
}

// streamURLPart scans one top-level value token by token, without building a tree: it returns the
// first key named url or *_url, or part type image_url, audio_url or video_url, at any depth. A
// value that does not read as JSON, or nests deeper than maxScanDepth, fails closed.
func streamURLPart(raw json.RawMessage) string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return "(undecodable)"
	}
	found, err := scanTokens(dec, tok, 0)
	if err != nil {
		return "(undecodable)"
	}
	return found
}

func scanTokens(dec *json.Decoder, tok json.Token, depth int) (string, error) {
	d, ok := tok.(json.Delim)
	if !ok {
		return "", nil
	}
	if depth >= maxScanDepth {
		return "(too deep)", nil
	}
	if d == '[' {
		for dec.More() {
			t, err := dec.Token()
			if err != nil {
				return "", err
			}
			if f, err := scanTokens(dec, t, depth+1); f != "" || err != nil {
				return f, err
			}
		}
		_, err := dec.Token()
		return "", err
	}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return "", err
		}
		k, _ := kt.(string)
		if k == "url" || strings.HasSuffix(k, "_url") {
			return k, nil
		}
		t, err := dec.Token()
		if err != nil {
			return "", err
		}
		if s, isStr := t.(string); isStr && k == "type" && urlPartTypes[s] {
			return s, nil
		}
		if f, err := scanTokens(dec, t, depth+1); f != "" || err != nil {
			return f, err
		}
	}
	_, err := dec.Token()
	return "", err
}

// withoutToolSchemas returns the tools / functions list with each tool's JSON Schema
// (function.parameters, or parameters directly) taken out and checked separately: a schema
// names parameters, so a parameter called url is a name the model fills in, not something a
// backend fetches (docs/gateway.md). The rest of every tool is returned for the normal scan.
// A schema that fails schemaCarriesURL is kept in the result so the normal scan refuses it.
func withoutToolSchemas(v any) any {
	list, ok := v.([]any)
	if !ok {
		return v
	}
	out := make([]any, 0, len(list))
	for _, it := range list {
		out = append(out, stripSchema(it, true))
	}
	return out
}

func stripSchema(it any, descend bool) any {
	m, ok := it.(map[string]any)
	if !ok {
		return it
	}
	cp := make(map[string]any, len(m))
	for k, x := range m {
		switch {
		case k == "parameters" && !schemaCarriesURL(x):
			// exempt: only names of parameters, no URL value anywhere in it
		case k == "function" && descend:
			cp[k] = stripSchema(x, false)
		default:
			cp[k] = x
		}
	}
	return cp
}

// schemaKeyMaps are the schema keywords whose object keys are NAMES (of parameters or of
// definitions), the only place a key called url is allowed.
var schemaKeyMaps = map[string]bool{"properties": true, "patternProperties": true, "$defs": true, "definitions": true, "dependentSchemas": true}

// schemaCarriesURL reports whether a JSON Schema holds a URL anywhere but as a parameter
// name: a url key outside a name map, or any value-carrying keyword (default, enum, const,
// examples, ...) whose value contains a url key or a URL-typed part.
func schemaCarriesURL(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			if schemaKeyMaps[k] {
				names, ok := x.(map[string]any)
				if !ok {
					return true
				}
				for _, sub := range names {
					if schemaCarriesURL(sub) {
						return true
					}
				}
				continue
			}
			if k == "url" || strings.HasSuffix(k, "_url") {
				return true
			}
			switch k {
			case "default", "enum", "const", "examples", "example":
				if findURLPart(x) != "" || hasURLField(x) {
					return true
				}
			default:
				if schemaCarriesURL(x) {
					return true
				}
			}
		}
	case []any:
		for _, x := range v {
			if schemaCarriesURL(x) {
				return true
			}
		}
	}
	return false
}

// findURLPart looks through v (a part, or lists of them) for a URL-bearing part.
func findURLPart(v any) string {
	switch v := v.(type) {
	case map[string]any:
		typ, _ := v["type"].(string)
		if urlPartTypes[typ] || hasURLField(v) {
			if typ == "" {
				return "(untyped)"
			}
			return typ
		}
		for _, x := range v {
			if t := findURLPart(x); t != "" {
				return t
			}
		}
	case []any:
		for _, x := range v {
			if t := findURLPart(x); t != "" {
				return t
			}
		}
	}
	return ""
}

func hasURLField(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			if k == "url" || strings.HasSuffix(k, "_url") || hasURLField(x) {
				return true
			}
		}
	case []any:
		for _, x := range v {
			if hasURLField(x) {
				return true
			}
		}
	}
	return false
}

// keyAlias is the limit window's name: "" for the admin key, which has none.
func (cl *call) keyAlias() string {
	if cl.caller.kind == callerKey {
		return cl.caller.key.Alias
	}
	return ""
}

// tlpAdmit judges the call for role (the requested role or a fallback).
func (s *Server) tlpAdmit(cl *call, role *Role) Admission {
	return Admit(role.ceiling, role.LeavesLab, cl.caller.sender(), cl.tlpFields)
}

// readBody reads and decodes the body. raw is the bytes posted, data the OpenAI body they stand
// for (raw itself without xlate).
func readBody(w http.ResponseWriter, r *http.Request, xlate func([]byte) ([]byte, *apiError)) (body map[string]json.RawMessage, raw, data []byte, _ *apiError) {
	if r.ContentLength > MaxBodyBytes {
		return nil, nil, nil, errTooLarge
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		return nil, nil, nil, errTooLarge
	}
	if err != nil {
		return nil, nil, nil, badRequest("invalid_request", "the request body could not be read")
	}
	raw = data
	if xlate != nil {
		var xerr *apiError
		if data, xerr = xlate(data); xerr != nil {
			return nil, nil, nil, xerr
		}
	}
	body, apiErr := decodeBody(data)
	return body, raw, data, apiErr
}

// decodeBody reads the body's top-level object key by key. A key given twice is refused (the
// decoder would keep the last silently), and so is a case variant of model or stream, which a
// case-insensitive upstream decoder could read in place of the key the gateway checked.
func decodeBody(data []byte) (map[string]json.RawMessage, *apiError) {
	notObject := badRequest("invalid_json", "the request body is not a JSON object")
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, notObject
	}
	body := map[string]json.RawMessage{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, notObject
		}
		k, _ := kt.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, notObject
		}
		if _, dup := body[k]; dup {
			return nil, badRequest("invalid_json", "the request body gives the key "+strconv.Quote(k)+" twice")
		}
		for _, exact := range []string{"model", "stream"} {
			if k != exact && strings.EqualFold(k, exact) {
				return nil, badRequest("invalid_request", "the request body key "+strconv.Quote(k)+
					" is a case variant of "+exact+": only the exact spelling is read")
			}
		}
		body[k] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, notObject
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, badRequest("invalid_json", "the request body is not one JSON object")
	}
	return body, nil
}

// record settles the call's reservation against the reply's tokens and writes its usage record.
func (s *Server) record(cl *call) {
	var cost *float64
	cl.unserved() // a reply that served was settled as it was sent
	s.limits.Settle(cl.res, cl.keyAlias(), cl.servedRole, cl.usage.total())
	for _, d := range cl.discarded {
		s.limits.Spend(cl.keyAlias(), d.role, d.tokens)
	}
	if cl.servedRole != "" && cl.status >= 200 && cl.status < 300 {
		// a refused or failed call has no cost (null), not a cost of 0
		total := cl.usage.total()
		if per := s.cfg.Roles[cl.servedRole].CostPer1KTokens; per != nil {
			c := float64(total) * *per / 1000
			if !math.IsNaN(c) {
				cost = &c
			}
		}
	}
	s.counters.call(cl.alias, cl.status, cl.refused)
	if s.usage == nil {
		return
	}
	rec := UsageRecord{
		TS: cl.start.UTC().Format(time.RFC3339Nano), TurnID: cl.id, GatewayTag: cl.tag,
		Key: cl.caller.alias(), Owner: cl.caller.owner(), ModelRole: cl.alias, Model: cl.alias,
		CallType: cl.kind, Stream: cl.stream, Status: cl.status,
		InputTokens: cl.usage.input, OutputTokens: cl.usage.output,
		CacheReadTokens: cl.usage.cacheRead, CostUSD: cost,
		DurationMS: s.now().Sub(cl.start).Milliseconds(), Fallbacks: cl.fallbacks,
		MaskedCredentials: cl.masked, UsageEstimated: cl.usage.estimated, LengthStop: cl.lengthStop,
		ThinkingBudgetTokens: cl.budget, TLP: cl.tlp, Count: 1, TripFields: cl.trip,
		WrongModelDeployment: cl.wrongModel,
	}
	if t := cl.run; t != nil {
		rec.TraceFields = &TraceFields{TraceID: optional(t.TraceID), SpanID: optional(t.SpanID),
			ParentSpanID: optional(t.ParentSpanID), TraceVerified: t.Verified, ToolCalls: cl.toolCalls}
	}
	if h := cl.hold; h != nil {
		if h.wrap {
			rec.BudgetPhase = phaseWrapUp
		}
		rec.WrapUpViolation = cl.violation
	}
	rec.BudgetHeld = cl.budgetHeld
	if cl.usage.cacheRead != nil {
		hit := *cl.usage.cacheRead > 0
		rec.CacheHit = &hit
	}
	if cl.servedRole != "" {
		rec.ServedRole, rec.Deployment = &cl.servedRole, &cl.deployment
	}
	if cl.errorCode != "" {
		rec.ErrorCode = &cl.errorCode
	}
	if cl.upstreamEr != "" {
		rec.UpstreamError = &cl.upstreamEr
	}
	if cl.ttft != nil {
		ms := cl.ttft.Milliseconds()
		rec.TTFTMS = &ms
	}
	answered, ok := cl.mark.at()
	if !ok { // nothing was written to the caller (it hung up), or a stream that only now ends
		answered = s.now()
	}
	if cl.refused {
		s.usage.appendRefusal(rec, answered)
		return
	}
	if err := s.usage.append(rec, answered); err != nil {
		s.log.Error("usage record not written", "request_id", cl.id, "err", err)
	}
}

// optional is s, or null for the empty string.
func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// maskBody masks credentials in every field of the body but model (a role alias the caller chose):
// messages of every role, tool results, system text, embedding input, extra fields. It replaces the
// fields in place and returns the number of values masked. The pattern list is credmask's.
func (s *Server) maskBody(body map[string]json.RawMessage) (int, *apiError) {
	total := 0
	for k, raw := range body {
		if k == "model" {
			continue
		}
		out, n, err := s.masker.Field(k, raw)
		if err != nil {
			return 0, badRequest("invalid_json", "the request body could not be read for masking")
		}
		if n > 0 {
			body[k] = out
			total += n
		}
	}
	return total, nil
}
