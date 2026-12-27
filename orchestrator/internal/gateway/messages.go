// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// The Anthropic Messages caller route (ADR-0058). A caller that speaks only the Messages protocol
// (an SDK, a coding agent pointed at a base URL) posts to /v1/messages with a role alias as its
// model. The request is translated into the OpenAI chat body the gateway already serves and runs
// through the same modelCall as POST /v1/chat/completions: the same key scope, TLP admission, limits,
// ordered deployments, fallbacks and usage record. Only the two ends differ: the body in, and the
// reply out (translated back by messagesWriter, below).

const (
	routeMessages    = "POST /v1/messages"
	routeCountTokens = "POST /v1/messages/count_tokens"
	routeModels      = "GET /v1/models"
)

// isAnthropicRoute: the request is answered in the Messages protocol's shapes. GET /v1/models is
// shared with the OpenAI listing; a caller that sends the anthropic-version header (every
// Anthropic SDK does, an OpenAI client never does) gets the Messages listing.
func isAnthropicRoute(route string, r *http.Request) bool {
	switch route {
	case routeMessages, routeCountTokens:
		return true
	case routeModels:
		return r.Header.Get("Anthropic-Version") != ""
	}
	return false
}

// serveAnthropic handles the Messages routes: authentication by x-api-key or Authorization: Bearer,
// then the same concurrency cap and modelCall as the chat route, every reply in Messages shapes.
func (s *Server) serveAnthropic(rw http.ResponseWriter, r *http.Request, route string) {
	aw := newMessagesWriter(rw)
	defer aw.finish()
	c := s.secrets.authenticateAnthropic(r)
	if c == nil {
		s.refuseKey(aw, r)
		return
	}
	if s.fleetRefused(aw, c) {
		return
	}
	switch route {
	case routeModels:
		s.modelsAnthropic(aw, c)
	case routeCountTokens:
		(&apiError{status: http.StatusNotImplemented, typ: "api_error", code: "not_implemented",
			message: "token counting is not served by this gateway: the count of a local model is its own tokenizer's, which the gateway does not hold"}).write(aw)
	default:
		run, ok := s.admitRunOrRefuse(aw, r, c)
		if !ok {
			return
		}
		release, ok := s.inflight.acquire(c.alias())
		if !ok {
			if n := s.inflight.refusals(s.now()); n > 0 {
				s.log.Warn("calls refused: too many in flight", "refused", n)
			}
			errConcurrency.write(aw)
			return
		}
		defer release()
		aw.translate = true
		s.modelCallWith(aw, r, c, "chat", run, func(data []byte) ([]byte, *apiError) {
			aw.reqBytes = len(data)
			return messagesToChat(data)
		})
	}
}

// modelsAnthropic lists the chat roles the caller may call, in the Messages listing's shape.
func (s *Server) modelsAnthropic(w http.ResponseWriter, c *caller) {
	var ids []string
	switch c.kind {
	case callerTelemetry:
		errRoute.write(w)
		return
	case callerAdmin:
		ids = sortedKeys(s.cfg.Roles)
	default:
		ids = append([]string(nil), c.key.Roles...)
		sort.Strings(ids)
	}
	data := make([]map[string]string, 0, len(ids))
	for _, id := range ids {
		if role := s.cfg.Roles[id]; role != nil && role.Kind == "chat" {
			data = append(data, map[string]string{"type": "model", "id": id, "display_name": id,
				"created_at": "1970-01-01T00:00:00Z"})
		}
	}
	body := map[string]any{"data": data, "has_more": false, "first_id": nil, "last_id": nil}
	if len(data) > 0 {
		body["first_id"], body["last_id"] = data[0]["id"], data[len(data)-1]["id"]
	}
	writeJSON(w, http.StatusOK, body)
}

// ---- request: Messages -> OpenAI chat ----

type msgsRequest struct {
	Model         string          `json:"model"`
	System        json.RawMessage `json:"system"`
	Messages      []msgsMessage   `json:"messages"`
	MaxTokens     json.RawMessage `json:"max_tokens"`
	Temperature   *float64        `json:"temperature"`
	TopP          *float64        `json:"top_p"`
	StopSequences []string        `json:"stop_sequences"`
	Stream        bool            `json:"stream"`
	Tools         []msgsTool      `json:"tools"`
	ToolChoice    json.RawMessage `json:"tool_choice"`
}

type msgsMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type msgsTool struct {
	Type        string          `json:"type"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

type msgsBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
	IsError   bool            `json:"is_error"`
}

func msgsBad(msg string) *apiError { return badRequest("invalid_request", msg) }

// messagesToChat translates a Messages request body into the OpenAI chat body the gateway serves.
// What it cannot carry is refused (400), never dropped silently: images and documents, server-side
// tools. Fields with no meaning for a lab backend (metadata, top_k, thinking, cache_control,
// service_tier) are ignored, and thinking blocks of earlier turns are dropped.
func messagesToChat(data []byte) ([]byte, *apiError) {
	var req msgsRequest
	if dec := json.NewDecoder(bytes.NewReader(data)); dec.Decode(&req) != nil {
		return nil, badRequest("invalid_json", "the request body is not a valid Messages request")
	}
	if req.Model == "" {
		return nil, msgsBad("the body needs a string model")
	}
	if n, ok := jsonInt(req.MaxTokens, 1); !ok || n < 1 {
		return nil, msgsBad("max_tokens is required and must be a JSON integer >= 1")
	}
	if len(req.Messages) == 0 {
		return nil, msgsBad("messages must be a non-empty list")
	}
	out := map[string]any{"model": req.Model, "max_tokens": json.RawMessage(req.MaxTokens)}
	var msgs []map[string]any
	if len(req.System) > 0 && string(req.System) != "null" {
		text, err := msgsText(req.System, "system")
		if err != nil {
			return nil, err
		}
		if text != "" {
			msgs = append(msgs, map[string]any{"role": "system", "content": text})
		}
	}
	for _, m := range req.Messages {
		conv, err := msgsConvert(m)
		if err != nil {
			return nil, err
		}
		msgs = append(msgs, conv...)
	}
	if len(msgs) == 0 {
		return nil, msgsBad("messages hold no content")
	}
	out["messages"] = msgs
	if req.Temperature != nil {
		out["temperature"] = *req.Temperature
	}
	if req.TopP != nil {
		out["top_p"] = *req.TopP
	}
	if len(req.StopSequences) > 0 {
		out["stop"] = req.StopSequences
	}
	if req.Stream {
		out["stream"] = true
		out["stream_options"] = map[string]any{"include_usage": true}
	}
	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			if t.Type != "" && t.Type != "custom" {
				return nil, badRequest("unsupported_parameter", "tool type "+t.Type+" is not supported: only custom tools (name, description, input_schema) are")
			}
			if t.Name == "" {
				return nil, msgsBad("every tool needs a name")
			}
			params := t.InputSchema
			if len(params) == 0 || string(params) == "null" {
				params = json.RawMessage(`{"type":"object","properties":{}}`)
			}
			fn := map[string]any{"name": t.Name, "parameters": params}
			if t.Description != "" {
				fn["description"] = t.Description
			}
			tools = append(tools, map[string]any{"type": "function", "function": fn})
		}
		out["tools"] = tools
	}
	if len(req.ToolChoice) > 0 && string(req.ToolChoice) != "null" {
		var tc struct {
			Type                   string `json:"type"`
			Name                   string `json:"name"`
			DisableParallelToolUse bool   `json:"disable_parallel_tool_use"`
		}
		if json.Unmarshal(req.ToolChoice, &tc) != nil {
			return nil, msgsBad("tool_choice must be an object")
		}
		switch tc.Type {
		case "auto":
			out["tool_choice"] = "auto"
		case "any":
			out["tool_choice"] = "required"
		case "none":
			out["tool_choice"] = "none"
		case "tool":
			out["tool_choice"] = map[string]any{"type": "function", "function": map[string]any{"name": tc.Name}}
		default:
			return nil, msgsBad("tool_choice type " + tc.Type + " is not supported")
		}
		if tc.DisableParallelToolUse {
			out["parallel_tool_calls"] = false
		}
	}
	return mustJSON(out), nil
}

// msgsText reads a text-or-blocks value (a system prompt, a tool result's content) as text.
func msgsText(raw json.RawMessage, what string) (string, *apiError) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, nil
	}
	var blocks []msgsBlock
	if json.Unmarshal(raw, &blocks) != nil {
		return "", msgsBad(what + " must be a string or a list of text blocks")
	}
	parts := make([]string, 0, len(blocks))
	for _, b := range blocks {
		if b.Type != "text" {
			return "", badRequest("unsupported_parameter", what+" block type "+b.Type+" is not supported: only text is")
		}
		parts = append(parts, b.Text)
	}
	return strings.Join(parts, "\n\n"), nil
}

// msgsConvert turns one Messages turn into the OpenAI messages it stands for: a user turn's
// tool_result blocks become tool messages (before its text), an assistant turn's tool_use blocks
// become tool_calls. A system turn in the middle of the conversation (some clients send one) stays
// a system message where it is.
func msgsConvert(m msgsMessage) ([]map[string]any, *apiError) {
	switch m.Role {
	case "system":
		text, err := msgsText(m.Content, "system message content")
		if err != nil || text == "" {
			return nil, err
		}
		return []map[string]any{{"role": "system", "content": text}}, nil
	case "user", "assistant":
	default:
		return nil, msgsBad("message role must be user, assistant or system")
	}
	var blocks []msgsBlock
	var s string
	if json.Unmarshal(m.Content, &s) == nil {
		blocks = []msgsBlock{{Type: "text", Text: s}}
	} else if json.Unmarshal(m.Content, &blocks) != nil {
		return nil, msgsBad("message content must be a string or a list of content blocks")
	}
	var texts []string
	var tools, calls []map[string]any
	for _, b := range blocks {
		switch b.Type {
		case "text":
			texts = append(texts, b.Text)
		case "thinking", "redacted_thinking":
			// a lab backend cannot verify another model's reasoning: dropped
		case "tool_use":
			if m.Role != "assistant" {
				return nil, msgsBad("tool_use blocks belong to assistant turns")
			}
			args := strings.TrimSpace(string(b.Input))
			if args == "" || args == "null" {
				args = "{}"
			}
			calls = append(calls, map[string]any{"id": b.ID, "type": "function",
				"function": map[string]any{"name": b.Name, "arguments": args}})
		case "tool_result":
			if m.Role != "user" {
				return nil, msgsBad("tool_result blocks belong to user turns")
			}
			text := ""
			if len(b.Content) > 0 && string(b.Content) != "null" {
				var err *apiError
				if text, err = msgsText(b.Content, "tool_result content"); err != nil {
					return nil, err
				}
			}
			if b.IsError {
				text = "Error: " + text
			}
			tools = append(tools, map[string]any{"role": "tool", "tool_call_id": b.ToolUseID, "content": text})
		default:
			return nil, badRequest("unsupported_parameter", "content block type "+b.Type+" is not supported: text, tool_use and tool_result are")
		}
	}
	out := tools
	text := strings.Join(texts, "\n\n")
	switch {
	case m.Role == "assistant" && len(calls) > 0:
		msg := map[string]any{"role": "assistant", "content": nil, "tool_calls": calls}
		if text != "" {
			msg["content"] = text
		}
		out = append(out, msg)
	case text != "" || (len(tools) == 0 && len(calls) == 0):
		out = append(out, map[string]any{"role": m.Role, "content": text})
	}
	return out, nil
}

// ---- reply: OpenAI chat -> Messages ----

// withErrorMembers adds members to the error object of a Messages error envelope.
func withErrorMembers(body []byte, members map[string]any) []byte {
	var env map[string]any
	var e map[string]json.RawMessage
	var outer map[string]json.RawMessage
	if json.Unmarshal(body, &outer) != nil || json.Unmarshal(outer["error"], &e) != nil {
		return body
	}
	for k, v := range members {
		e[k] = mustJSON(v)
	}
	env = map[string]any{}
	for k, v := range outer {
		env[k] = v
	}
	env["error"] = e
	return mustJSON(env)
}

// messagesError is the Messages error envelope for a gateway error. code is the gateway's own
// error code, an extra field the SDKs ignore, kept so a caller can tell tlp_refused from a
// model_not_allowed that share a type.
func messagesError(status int, typ, code, message string, id string) (int, []byte) {
	if code == "model_not_found" {
		status = http.StatusNotFound
	}
	t := "api_error"
	switch {
	case status == 404:
		t = "not_found_error"
	case status == 400 || status == 422:
		t = "invalid_request_error"
	case status == 401:
		t = "authentication_error"
	case status == 403:
		t = "permission_error"
	case status == 413:
		t = "request_too_large"
	case status == 429:
		t = "rate_limit_error"
	case status == 503 || status == 529:
		t = "overloaded_error"
	}
	e := map[string]any{"type": t, "message": message}
	if code != "" {
		e["code"] = code
	}
	env := map[string]any{"type": "error", "error": e}
	if id != "" {
		env["request_id"] = id
	}
	return status, mustJSON(env)
}

func stopReason(finish string) string {
	switch finish {
	case "length":
		return "max_tokens"
	case "tool_calls", "function_call":
		return "tool_use"
	case "content_filter":
		return "refusal"
	}
	return "end_turn"
}

type chatUsage struct {
	Prompt  *int `json:"prompt_tokens"`
	Compl   *int `json:"completion_tokens"`
	Details *struct {
		Cached *int `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
}

func (u *chatUsage) messages(estIn, estOut int) map[string]any {
	in, out := estIn, estOut
	if u != nil {
		if u.Prompt != nil {
			in = *u.Prompt
		}
		if u.Compl != nil {
			out = *u.Compl
		}
	}
	m := map[string]any{"input_tokens": in, "output_tokens": out}
	if u != nil && u.Details != nil && u.Details.Cached != nil {
		m["cache_read_input_tokens"] = *u.Details.Cached
	}
	return m
}

// messagesID is the reply's id: the gateway's request id with the Messages prefix.
func messagesID(w http.Header) string {
	return "msg_" + strings.TrimPrefix(w.Get("X-Request-Id"), "req-")
}

// chatToMessages translates a non-streamed chat.completion into a Messages reply.
func chatToMessages(data []byte, id string, reqBytes int) ([]byte, bool) {
	var rep struct {
		Model   string `json:"model"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content   *string `json:"content"`
				ToolCalls []struct {
					ID       string `json:"id"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage *chatUsage `json:"usage"`
	}
	if json.Unmarshal(data, &rep) != nil || len(rep.Choices) == 0 {
		return nil, false
	}
	ch := rep.Choices[0]
	content := []any{}
	text := ""
	if ch.Message.Content != nil && *ch.Message.Content != "" {
		text = *ch.Message.Content
		content = append(content, map[string]any{"type": "text", "text": text})
	}
	for _, tc := range ch.Message.ToolCalls {
		var input any = map[string]any{}
		if json.Unmarshal([]byte(tc.Function.Arguments), &input) != nil || input == nil {
			input = map[string]any{}
		}
		content = append(content, map[string]any{"type": "tool_use", "id": tc.ID, "name": tc.Function.Name, "input": input})
	}
	if len(content) == 0 {
		content = append(content, map[string]any{"type": "text", "text": ""})
	}
	return mustJSON(map[string]any{"id": id, "type": "message", "role": "assistant", "model": rep.Model,
		"content": content, "stop_reason": stopReason(ch.FinishReason), "stop_sequence": nil,
		"usage": rep.Usage.messages(estimateTokens(reqBytes), estimateTokens(len(text)))}), true
}

// messagesWriter answers a Messages route. It sits between modelCall and the connection: whatever
// the call writes (a chat.completion, a chat.completion.chunk stream, an error envelope) is
// translated into the Messages shape on the way out. A JSON reply is held and translated whole (on
// the flush modelCall does before it records the call, or on finish); a stream is translated event
// by event as it arrives.
type messagesWriter struct {
	inner     http.ResponseWriter
	rc        *http.ResponseController
	reqBytes  int
	translate bool // a 2xx JSON body is a chat.completion to translate (the messages route); else it is written as it is

	status      int
	stream      bool
	wroteHeader bool
	emitted     bool
	buf         bytes.Buffer

	// stream state
	pending    []byte
	started    bool
	completed  bool
	blockOpen  bool
	blockIndex int
	toolID     string
	toolIdx    int // the OpenAI tool_calls index of the open tool block, -1 when a text block is open
	finishSeen string
	usage      *chatUsage
	text       int
}

func newMessagesWriter(w http.ResponseWriter) *messagesWriter {
	return &messagesWriter{inner: w, rc: http.NewResponseController(w), toolIdx: -1}
}

func (m *messagesWriter) Header() http.Header { return m.inner.Header() }

func (m *messagesWriter) WriteHeader(code int) {
	if m.wroteHeader {
		return
	}
	m.wroteHeader, m.status = true, code
	ct := strings.ToLower(m.inner.Header().Get("Content-Type"))
	if code == http.StatusOK && strings.HasPrefix(ct, "text/event-stream") {
		m.stream = true
		m.inner.WriteHeader(code)
	}
}

func (m *messagesWriter) Write(p []byte) (int, error) {
	if !m.wroteHeader {
		m.WriteHeader(http.StatusOK)
	}
	if !m.stream {
		return m.buf.Write(p)
	}
	if m.completed {
		return len(p), nil
	}
	m.pending = append(m.pending, p...)
	for {
		i := bytes.Index(m.pending, []byte("\n\n"))
		if i < 0 {
			return len(p), nil
		}
		ev := m.pending[:i]
		m.pending = m.pending[i+2:]
		if err := m.event(ev); err != nil {
			return len(p), err
		}
	}
}

// Flush is the end of a JSON reply (modelCall flushes once, before it records the call): the
// translated reply is written. For a stream every event is flushed as it is sent.
func (m *messagesWriter) Flush() {
	if !m.stream {
		m.emit()
	}
}

// finish writes whatever is still owed: a JSON reply never flushed (an error written before
// modelCall's defer), or the end of a stream that broke.
func (m *messagesWriter) finish() {
	if m.stream {
		if m.started && !m.completed {
			m.completed = true
			_ = m.send("error", map[string]any{"type": "error", "error": map[string]any{
				"type": "api_error", "message": "the upstream stream ended before it completed"}})
		}
		return
	}
	m.emit()
}

func (m *messagesWriter) emit() {
	if m.emitted || !m.wroteHeader {
		return
	}
	m.emitted = true
	h := m.inner.Header()
	h.Del("Content-Length")
	status, body := m.status, m.buf.Bytes()
	if status >= 200 && status < 300 && !m.translate {
		// a body already in Messages shape (the model listing)
	} else if status >= 200 && status < 300 {
		if out, ok := chatToMessages(body, messagesID(h), m.reqBytes); ok {
			body = out
		} else {
			status, body = messagesError(http.StatusBadGateway, "", "upstream_unavailable", "the reply could not be read", messagesID(h))
		}
	} else {
		var env struct {
			Error struct {
				Message string          `json:"message"`
				Code    string          `json:"code"`
				Budget  string          `json:"budget"`
				Limit   json.RawMessage `json:"limit"`
				Used    json.RawMessage `json:"used"`
			} `json:"error"`
		}
		if json.Unmarshal(body, &env) != nil || env.Error.Message == "" {
			env.Error.Message = http.StatusText(status)
		}
		status, body = messagesError(status, "", env.Error.Code, env.Error.Message, messagesID(h))
		if env.Error.Budget != "" {
			// a run budget refusal keeps its names and counts (ADR-0047 decision 7)
			body = withErrorMembers(body, map[string]any{"budget": env.Error.Budget,
				"limit": env.Error.Limit, "used": env.Error.Used})
		}
	}
	writeParts(m.inner, status, body)
}

// send writes one Messages stream event and flushes it.
func (m *messagesWriter) send(name string, v any) error {
	extendDeadline(m.inner)
	if _, err := io.WriteString(m.inner, "event: "+name+"\ndata: "); err != nil {
		return err
	}
	if _, err := m.inner.Write(mustJSON(v)); err != nil {
		return err
	}
	if _, err := io.WriteString(m.inner, "\n\n"); err != nil {
		return err
	}
	return m.rc.Flush()
}

type chatChunk struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Choices []struct {
		Delta struct {
			Content   *string `json:"content"`
			ToolCalls []struct {
				Index    int    `json:"index"`
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"delta"`
		FinishReason *string `json:"finish_reason"`
	} `json:"choices"`
	Usage *chatUsage      `json:"usage"`
	Error json.RawMessage `json:"error"`
}

// event translates one chat stream event (the bytes between blank lines).
func (m *messagesWriter) event(raw []byte) error {
	var data string
	for _, line := range strings.Split(string(raw), "\n") {
		if d, ok := strings.CutPrefix(line, "data:"); ok {
			data = strings.TrimPrefix(d, " ")
		}
	}
	if data == "" {
		return nil
	}
	h := m.inner.Header()
	if data == "[DONE]" {
		return m.complete()
	}
	var ck chatChunk
	if json.Unmarshal([]byte(data), &ck) != nil {
		return nil
	}
	if filled(ck.Error) && len(ck.Choices) == 0 {
		m.completed = true
		return m.send("error", map[string]any{"type": "error", "error": map[string]any{
			"type": "api_error", "message": "the upstream reported an error mid-stream"}})
	}
	if !m.started {
		m.started = true
		est := estimateTokens(m.reqBytes)
		if err := m.send("message_start", map[string]any{"type": "message_start", "message": map[string]any{
			"id": messagesID(h), "type": "message", "role": "assistant", "model": ck.Model, "content": []any{},
			"stop_reason": nil, "stop_sequence": nil,
			"usage": map[string]any{"input_tokens": est, "output_tokens": 1}}}); err != nil {
			return err
		}
	}
	if ck.Usage != nil {
		m.usage = ck.Usage
	}
	for _, c := range ck.Choices {
		if c.Delta.Content != nil && *c.Delta.Content != "" {
			if err := m.openBlock(-1, "", ""); err != nil {
				return err
			}
			m.text += len(*c.Delta.Content)
			if err := m.send("content_block_delta", map[string]any{"type": "content_block_delta", "index": m.blockIndex,
				"delta": map[string]any{"type": "text_delta", "text": *c.Delta.Content}}); err != nil {
				return err
			}
		}
		for _, tc := range c.Delta.ToolCalls {
			if tc.ID != "" || tc.Function.Name != "" || !m.blockOpen || m.toolIdx != tc.Index {
				if err := m.openBlock(tc.Index, tc.ID, tc.Function.Name); err != nil {
					return err
				}
			}
			if tc.Function.Arguments != "" {
				if err := m.send("content_block_delta", map[string]any{"type": "content_block_delta", "index": m.blockIndex,
					"delta": map[string]any{"type": "input_json_delta", "partial_json": tc.Function.Arguments}}); err != nil {
					return err
				}
			}
		}
		if c.FinishReason != nil && *c.FinishReason != "" {
			m.finishSeen = *c.FinishReason
		}
	}
	return nil
}

// openBlock makes sure the right content block is open: a text block (tool -1), or the tool_use
// block of OpenAI tool call tool, closing the one before when it is another.
func (m *messagesWriter) openBlock(tool int, id, name string) error {
	if m.blockOpen && m.toolIdx == tool && (tool < 0 || id == "" || id == m.toolID) {
		return nil
	}
	if err := m.closeBlock(); err != nil {
		return err
	}
	block := map[string]any{"type": "text", "text": ""}
	if tool >= 0 {
		if id == "" {
			id = "toolu_" + strings.TrimPrefix(messagesID(m.inner.Header()), "msg_") + "_" + strconv.Itoa(tool)
		}
		block = map[string]any{"type": "tool_use", "id": id, "name": name, "input": map[string]any{}}
	}
	m.blockOpen, m.toolIdx, m.toolID = true, tool, id
	return m.send("content_block_start", map[string]any{"type": "content_block_start", "index": m.blockIndex, "content_block": block})
}

func (m *messagesWriter) closeBlock() error {
	if !m.blockOpen {
		return nil
	}
	m.blockOpen = false
	i := m.blockIndex
	m.blockIndex++
	return m.send("content_block_stop", map[string]any{"type": "content_block_stop", "index": i})
}

// complete ends the stream: the open block, then message_delta with the stop reason and the
// final usage (the usage chunk arrives after the finish chunk), then message_stop.
func (m *messagesWriter) complete() error {
	if m.completed || !m.started {
		return nil
	}
	m.completed = true
	if err := m.closeBlock(); err != nil {
		return err
	}
	u := m.usage.messages(estimateTokens(m.reqBytes), estimateTokens(m.text))
	if err := m.send("message_delta", map[string]any{"type": "message_delta",
		"delta": map[string]any{"stop_reason": stopReason(m.finishSeen), "stop_sequence": nil}, "usage": u}); err != nil {
		return err
	}
	return m.send("message_stop", map[string]any{"type": "message_stop"})
}
