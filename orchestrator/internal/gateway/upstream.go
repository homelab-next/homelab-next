// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/trace"
)

// maxReplyBytes bounds a non-streamed upstream reply the gateway reads. The reply is held once
// (its model is rewritten in place, see relayOpenAIReply); with the in-flight caps this bounds
// the memory replies can take.
const maxReplyBytes = 16 << 20

// NewUpstreamClient is the client for upstream calls. It follows no redirect (a redirect is an
// upstream failure: following one would carry the provider key to wherever Location points)
// and reads no proxy from the environment: proxy is used when, and only when, it is non-nil.
func NewUpstreamClient(proxy *url.URL) *http.Client {
	t := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if proxy != nil {
		t.Proxy = http.ProxyURL(proxy)
	}
	return &http.Client{
		Transport:     t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// UpstreamUserAgent is the fixed User-Agent of every upstream request.
const UpstreamUserAgent = "hnx-gateway"

// result is what one attempt did. answered: the caller has its reply (a success, or an upstream
// 4xx returned as-is); otherwise nothing was written and reason says why the next may be tried.
type result struct {
	answered     bool
	status       int
	code         string // the contract error code of a refusal, else ""
	usage        tokenUsage
	ttft         *time.Duration
	reason       string
	credsRefused bool
	// unsupported: the deployment cannot take this request at all (nothing was sent); the next
	// deployment may, and if none can this is the caller's answer.
	unsupported *apiError
	upstreamOK  bool // the upstream answered 2xx (whatever the gateway then did with the reply)
	// stopped: the fleet stop came before this attempt was sent
	stopped bool
	// upstreamErr: the bounded, scrubbed summary of the upstream's error reply that ended the
	// call (upstream_error.go); on the usage record when the upstream's refusal was the answer
	upstreamErr string
	emptyStream bool   // a stream failed before anything of it reached the caller
	hungUp      bool   // the caller left a begun stream before any of it was sent: usage is the charge
	broken      string // why a stream failed after part of it reached the caller
	lengthStop  string // the usage record's length_stop
	budget      *int   // the thinking budget the attempt was sent with (budget.go)
	toolCalls   int    // the tool calls the reply emitted (toolcalls.go)
	// wrongModel: the reply named another model than the deployment's (replymodel.go);
	// foundModel is what it named, for the log only
	wrongModel bool
	foundModel string
}

func failed(format string, a ...any) result { return result{reason: fmt.Sprintf(format, a...)} }

// attemptTimer cancels an attempt once it has waited the timeout: for the whole reply, or (a
// stream) for each next event, since reset is called per event.
type attemptTimer struct {
	caller context.Context // the caller's request: done when the caller hung up
	ctx    context.Context
	cancel context.CancelFunc
	timer  *time.Timer
	d      time.Duration
}

func newAttemptTimer(parent context.Context, d time.Duration) *attemptTimer {
	ctx, cancel := context.WithCancel(parent)
	return &attemptTimer{caller: parent, ctx: ctx, cancel: cancel, timer: time.AfterFunc(d, cancel), d: d}
}

func (a *attemptTimer) callerGone() bool { return a.caller.Err() != nil }

func (a *attemptTimer) reset() { a.timer.Reset(a.d) }

func (a *attemptTimer) stop() {
	a.timer.Stop()
	a.cancel()
}

// attempt sends the call to one deployment.
func (s *Server) attempt(w http.ResponseWriter, r *http.Request, cl *call, d *Deployment) (res result) {
	var (
		path   string
		body   []byte
		err    *apiError
		budget *int
	)
	defer func() { res.budget = budget }()
	switch {
	case d.Protocol == "anthropic":
		path = "/v1/messages"
		body, err = toAnthropic(cl.body, d.Model)
	case d.Locality == "local" && cl.urlPart() != "":
		// a local backend would fetch the URL from inside the lab (docs/gateway.md, "URL parts never reach a local backend")
		err = badRequest("unsupported_parameter", "the request ("+cl.urlPart()+")"+
			" carries a URL, which this gateway does not send to a local deployment")
	case cl.kind == "embedding":
		path, body, err = "/v1/embeddings", withModel(cl.body, d.Model, false), nil
	case cl.kind == "decision":
		path, body, err = "/v1/systemone", withModel(cl.body, d.Model, false), nil
	default:
		in := cl.body
		if budget = cl.thinkingBudget(d); budget != nil {
			in = withThinkingBudget(in, *budget)
		}
		path, body, err = "/v1/chat/completions", withModel(in, d.Model, cl.stream), nil
	}
	if err != nil {
		// this deployment cannot take the request; another one may (design review 4)
		return result{unsupported: err, reason: err.message}
	}
	// every attempt, retry or fallback, is a new upstream request: a stop since the call was
	// admitted sends none
	if !s.fleetAdmits(cl.caller) {
		return result{stopped: true}
	}
	cl.called = true
	at := newAttemptTimer(r.Context(), s.timeout)
	defer at.stop()
	req, rerr := http.NewRequestWithContext(at.ctx, http.MethodPost, d.BaseURL+path, bytes.NewReader(body))
	if rerr != nil {
		return failed("request: %v", rerr)
	}
	s.setUpstreamHeaders(req, d, cl.stream)
	// the gateway's own span, to an engine in the lab only: a trace id never leaves it
	// (ADR-0047 decision 2). The caller's header is never forwarded.
	if tp := cl.run.traceparent(); tp != "" && d.Locality == "local" {
		req.Header.Set(trace.Header, tp)
	}
	client := s.localClient
	if d.Locality == "cloud" {
		client = s.cloudClient
	}
	resp, derr := client.Do(req)
	if derr != nil {
		return failed("transport: %v", derr)
	}
	defer resp.Body.Close()
	var uerr upstreamError
	if resp.StatusCode >= 400 {
		uerr = readUpstreamError(resp.Body)
	}
	switch st := resp.StatusCode; {
	case st == http.StatusTooManyRequests || st >= 500:
		return failed("upstream HTTP %d: %s", st, uerr.excerpt(s.secrets.upstreamKey(d)))
	case st == http.StatusUnauthorized || st == http.StatusForbidden:
		res := failed("upstream HTTP %d: the gateway's credentials were refused: %s", st, uerr.excerpt(s.secrets.upstreamKey(d)))
		res.credsRefused = true
		return res
	case st >= 400:
		e := upstreamRejected(st, uerr.identifiers())
		if st == http.StatusBadRequest && uerr.contextExceeded() {
			e = contextExceeded(uerr.identifiers())
		}
		excerpt := uerr.excerpt(s.secrets.upstreamKey(d))
		s.log.Warn("upstream rejected the request", "request_id", cl.id, "deployment", d.ID,
			"upstream_status", st, "upstream_error", excerpt)
		cl.unserved() // an upstream error status costs nothing
		e.write(w)
		return result{answered: true, status: st, code: e.code, upstreamErr: excerpt}
	case st < 200 || st >= 300:
		return failed("upstream HTTP %d (no redirect is followed)", st)
	}
	// the upstream accepted the call and may have generated its answer: if the gateway throws the
	// reply away (malformed, over the cap, over the reply budget, a stream that failed before its
	// first content), the attempt is still charged
	defer func() { res.upstreamOK = true }()
	isSSE := strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	switch {
	case cl.stream && isSSE && d.Protocol == "anthropic":
		return s.relayAnthropicStream(w, resp, cl, at, s.secrets.upstreamKey(d))
	case cl.stream && isSSE:
		return s.relayOpenAIStream(w, resp, cl, d, at, s.secrets.upstreamKey(d))
	case isSSE:
		return failed("an event stream answered a request that did not ask for one")
	case cl.stream:
		// nothing has reached the caller: another deployment may still stream the answer
		return failed("a stream was asked for and the upstream answered %q", resp.Header.Get("Content-Type"))
	}
	data, over, held, rerr := readCapped(resp.Body, resp.ContentLength, maxReplyBytes, s.replies.taker(cl.caller.alias()))
	defer s.replies.give(cl.caller.alias(), held) // after the reply is written
	switch {
	case errors.Is(rerr, errOverBudget):
		// the gateway is holding as many reply bytes as it may: the caller is told so, at once
		s.log.Warn("reply refused: the in-flight reply budget is spent", "request_id", cl.id, "deployment", d.ID)
		cl.unserved() // the discarded reply is charged by the caller of this attempt
		errOverloaded.write(w)
		return result{answered: true, status: errOverloaded.status, code: errOverloaded.code}
	case rerr != nil:
		return failed("reading the reply: %v", rerr)
	case over:
		return failed("reply over %d bytes", maxReplyBytes)
	}
	if d.Protocol == "anthropic" {
		return s.relayAnthropicReply(w, data, cl)
	}
	if cl.kind == "decision" {
		return relayDecisionReply(w, data, cl)
	}
	return relayOpenAIReply(w, data, cl, d)
}

func (s *Server) setUpstreamHeaders(req *http.Request, d *Deployment, stream bool) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", UpstreamUserAgent)
	if stream {
		req.Header.Set("Accept", "text/event-stream")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	key := s.secrets.upstreamKey(d)
	if d.Protocol == "anthropic" {
		req.Header.Set("anthropic-version", "2023-06-01")
		if key != "" {
			req.Header.Set("x-api-key", key)
		}
		return
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
}

// engineLengthFields are request fields a serving engine reads as an output length in place of
// (or beside) the max_tokens the gateway reserved from.
var engineLengthFields = []string{"n_predict"}

// withModel re-encodes the request body with model replaced by the backend id (ADR-0038 d3) and, for a
// stream, stream_options.include_usage set so the reply's tokens can be counted (ADR-0038 d4).
func withModel(body map[string]json.RawMessage, model string, stream bool) []byte {
	out := make(map[string]json.RawMessage, len(body))
	for k, v := range body {
		out[k] = v
	}
	out["model"] = mustJSON(model)
	// engine-specific output-length fields are never forwarded: admission reserves from
	// max_completion_tokens / max_tokens / n, and llama-server lets n_predict override them, so a
	// call that reserved one token could otherwise generate a whole context
	for _, f := range engineLengthFields {
		delete(out, f)
	}
	if stream {
		opts := map[string]json.RawMessage{}
		_ = json.Unmarshal(body["stream_options"], &opts)
		if opts == nil {
			opts = map[string]json.RawMessage{}
		}
		opts["include_usage"] = json.RawMessage("true")
		out["stream_options"] = mustJSON(opts)
	}
	return mustJSON(out)
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // only ever called on values that marshal
	}
	return b
}

// relayOpenAIReply returns an OpenAI-compatible JSON reply with model set to the role alias. The
// reply is not decoded and re-encoded: its top-level model values are located and the reply is
// written around them, so it is held in memory once. With d.CheckReplyModel a reply that names
// another model is not relayed.
func relayOpenAIReply(w http.ResponseWriter, data []byte, cl *call, d *Deployment) result {
	vals, open, ok := topLevel(data, "model", "usage", "choices")
	if !ok {
		return failed("the reply is not a JSON object")
	}
	if d.CheckReplyModel {
		if found, same := namesModel(data, vals["model"], d.Model); !same {
			return wrongModel(found)
		}
	}
	u, ok := openAIUsage(last(data, vals["usage"]))
	if !ok {
		u = estimateUsage(cl, replyContentBytes(last(data, vals["choices"])))
	}
	cl.markServed(w)
	if cl.run != nil { // only a bound call's record says how many
		cl.emitted = replyToolCalls(last(data, vals["choices"]))
	}
	if cl.wrapping() {
		cl.names = replyToolNames(last(data, vals["choices"]))
	}
	cl.replying(u)
	writeParts(w, http.StatusOK, replaceValues(data, vals["model"], open, "model", mustJSON(cl.alias))...)
	return result{answered: true, status: http.StatusOK, usage: u,
		lengthStop: replyLengthStop(last(data, vals["choices"])), toolCalls: cl.emitted}
}

// relayDecisionReply returns a decision backend's reply unchanged (it names no model: there is
// nothing to rewrite). The reply must be a JSON object with an answers object; usage is its
// usage.input_tokens and usage.output_tokens, else estimated from the request's size.
func relayDecisionReply(w http.ResponseWriter, data []byte, cl *call) result {
	vals, _, ok := topLevel(data, "answers", "usage")
	if !ok || !isJSONObject(last(data, vals["answers"])) {
		return failed("the decision reply is not a JSON object with answers")
	}
	u := estimateUsage(cl, 0)
	var rep struct {
		In  *int `json:"input_tokens"`
		Out *int `json:"output_tokens"`
	}
	if json.Unmarshal(last(data, vals["usage"]), &rep) == nil && rep.In != nil && *rep.In >= 0 {
		u = tokenUsage{input: rep.In, output: rep.Out}
		if rep.Out == nil || *rep.Out < 0 {
			zero := 0
			u.output = &zero
		}
	}
	cl.markServed(w)
	cl.replying(u)
	writeParts(w, http.StatusOK, data)
	return result{answered: true, status: http.StatusOK, usage: u}
}

// replyContentBytes is the size of a chat reply's message contents (0 for anything else).
func replyContentBytes(raw json.RawMessage) int {
	var choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	_ = json.Unmarshal(raw, &choices)
	n := 0
	for _, c := range choices {
		n += len(c.Message.Content)
	}
	return n
}

// lengthStop is the usage record's length_stop for a reply that ended with finish: "" unless it
// stopped at its output limit. answered: the reply carried answer text or a tool call.
func lengthStop(finish string, answered bool) string {
	switch {
	case finish != "length":
		return ""
	case answered:
		return LengthStopPartial
	}
	return LengthStopEmpty
}

// answerFields are the fields of a message or a delta that are an answer to the caller.
// Reasoning is not one.
var answerFields = []string{"content", "tool_calls", "function_call", "refusal", "audio"}

// hasAnswer: m carries answer text or a tool call.
func hasAnswer(m map[string]json.RawMessage) bool {
	for _, f := range answerFields {
		if isAnswer(m[f]) {
			return true
		}
	}
	return false
}

// isAnswer: an answer field's value says something. A string of white space alone does not. The
// value is read where it lies, never decoded: a reply can be large (relayOpenAIReply).
func isAnswer(raw json.RawMessage) bool {
	if len(raw) < 2 || raw[0] != '"' {
		return filled(raw)
	}
	for i := 1; i < len(raw)-1; i++ {
		switch {
		case raw[i] == ' ':
		case raw[i] == '\\' && (raw[i+1] == 'n' || raw[i+1] == 'r' || raw[i+1] == 't'):
			i++
		default:
			return true
		}
	}
	return false
}

// replyLengthStop is lengthStop of a whole reply's choices: empty only when no choice answered.
func replyLengthStop(choices json.RawMessage) string {
	if len(choices) == 0 || choices[0] != '[' {
		return ""
	}
	finish, answered := "", false
	for i := skipSpace(choices, 1); i < len(choices) && choices[i] != ']'; {
		end := scanValue(choices, i)
		choice := choices[i:end]
		if vals, _, ok := topLevel(choice, "finish_reason", "message"); ok {
			if string(last(choice, vals["finish_reason"])) == `"length"` {
				finish = "length"
			}
			message := last(choice, vals["message"])
			if fields, _, ok := topLevel(message, answerFields...); ok {
				for _, f := range answerFields {
					answered = answered || isAnswer(last(message, fields[f]))
				}
			}
		}
		if i = skipSpace(choices, end); i < len(choices) && choices[i] == ',' {
			i = skipSpace(choices, i+1)
		}
	}
	return lengthStop(finish, answered)
}

// estimateUsage is the usage counted for a reply that reported none (ADR-0038 d4 and R16): input estimated
// from the request body's size, output from the reply's content (none for an embedding).
func estimateUsage(cl *call, contentBytes int) tokenUsage {
	in := estimateTokens(cl.bodyBytes)
	out := estimateTokens(contentBytes)
	return tokenUsage{input: &in, output: &out, estimated: true}
}

// openAIUsage reads an OpenAI usage object; ok is false when there is none.
func openAIUsage(raw json.RawMessage) (tokenUsage, bool) {
	var u struct {
		Prompt     *int `json:"prompt_tokens"`
		Completion *int `json:"completion_tokens"`
		Details    *struct {
			Cached *int `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
	}
	if len(raw) == 0 || string(raw) == "null" || json.Unmarshal(raw, &u) != nil {
		return tokenUsage{}, false
	}
	t := tokenUsage{input: u.Prompt, output: u.Completion}
	if u.Details != nil && u.Details.Cached != nil && *u.Details.Cached >= 0 {
		t.cacheRead = u.Details.Cached
	}
	return t, true
}
