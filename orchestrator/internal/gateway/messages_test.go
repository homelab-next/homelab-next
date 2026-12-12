// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// msgs posts a Messages request with the x-api-key a Messages SDK sends.
func (f *fixture) msgs(key string, body any, headers ...string) reply {
	f.t.Helper()
	return f.msgsAs(key, "x-api-key", body, headers...)
}

func (f *fixture) msgsAs(key, header string, body any, headers ...string) reply {
	f.t.Helper()
	req, err := http.NewRequest("POST", f.gw.URL+"/v1/messages", bytes.NewReader(mustJSON(body)))
	if err != nil {
		f.t.Fatal(err)
	}
	if key != "" {
		if header == "Authorization" {
			key = "Bearer " + key
		}
		req.Header.Set(header, key)
	}
	req.Header.Set("anthropic-version", "2023-06-01")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return reply{resp.StatusCode, resp.Header, data}
}

func msgsBody(model string, extra ...any) map[string]any {
	b := map[string]any{"model": model, "max_tokens": 64,
		"messages": []any{map[string]any{"role": "user", "content": "Say hello."}}}
	for i := 0; i+1 < len(extra); i += 2 {
		b[extra[i].(string)] = extra[i+1]
	}
	return b
}

// anthropicErr is the Messages error envelope's (type, code).
func anthropicErr(t *testing.T, r reply) (string, string) {
	t.Helper()
	m := r.json(t)
	e, _ := m["error"].(map[string]any)
	if m["type"] != "error" || e == nil {
		t.Fatalf("not a Messages error envelope (%d): %s", r.status, r.body)
	}
	typ, _ := e["type"].(string)
	code, _ := e["code"].(string)
	return typ, code
}

// sseEvents parses a Messages event stream into (event name, data object) pairs.
func sseEvents(t *testing.T, body []byte) (names []string, data []map[string]any) {
	t.Helper()
	for _, block := range strings.Split(strings.TrimSpace(string(body)), "\n\n") {
		var name, payload string
		for _, line := range strings.Split(block, "\n") {
			if v, ok := strings.CutPrefix(line, "event: "); ok {
				name = v
			}
			if v, ok := strings.CutPrefix(line, "data: "); ok {
				payload = v
			}
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(payload), &m); err != nil {
			t.Fatalf("event %q is not JSON: %q", name, payload)
		}
		if m["type"] != name {
			t.Fatalf("event name %q, data type %v", name, m["type"])
		}
		names, data = append(names, name), append(data, m)
	}
	return
}

func TestMessagesTextReply(t *testing.T) {
	f := newFixture(t)
	body := msgsBody("chat-a", "system", []any{map[string]any{"type": "text", "text": "Be brief."}},
		"stop_sequences", []string{"END"}, "temperature", 0.5, "metadata", map[string]any{"user_id": "x"})
	body["messages"] = []any{map[string]any{"role": "user", "content": []any{
		map[string]any{"type": "text", "text": "Say hello.", "cache_control": map[string]any{"type": "ephemeral"}}}}}
	// both key headers work
	for _, hdr := range []string{"x-api-key", "Authorization"} {
		r := f.msgsAs(agentKey, hdr, body)
		if r.status != 200 || r.header.Get("Content-Type") != "application/json" {
			t.Fatalf("%s: %d %s", hdr, r.status, r.body)
		}
		m := r.json(t)
		blocks, _ := m["content"].([]any)
		if m["type"] != "message" || m["role"] != "assistant" || m["model"] != "chat-a" || m["stop_reason"] != "end_turn" ||
			len(blocks) != 1 || blocks[0].(map[string]any)["text"] != "hello from one" ||
			!strings.HasPrefix(m["id"].(string), "msg_") {
			t.Fatalf("%s: reply %s", hdr, r.body)
		}
		u := m["usage"].(map[string]any)
		if u["input_tokens"] != float64(5) || u["output_tokens"] != float64(7) {
			t.Fatalf("usage %v", u)
		}
	}
	sent := f.up1.calls()[0]
	if sent.path != "/v1/chat/completions" || sent.body["model"] != "backend-a1" || sent.body["max_tokens"] != float64(64) ||
		sent.body["temperature"] != 0.5 || sent.body["stop"].([]any)[0] != "END" {
		t.Fatalf("upstream saw %s", sent.raw)
	}
	msgs := sent.body["messages"].([]any)
	if len(msgs) != 2 || msgs[0].(map[string]any)["role"] != "system" || msgs[0].(map[string]any)["content"] != "Be brief." ||
		msgs[1].(map[string]any)["content"] != "Say hello." {
		t.Fatalf("messages %v", msgs)
	}
	if _, has := sent.body["metadata"]; has {
		t.Fatal("metadata was forwarded")
	}
	// the call is recorded like a chat call, under the caller's key
	recs := f.records()
	if len(recs) != 2 || recs[0]["key"] != "agent-a" || recs[0]["call_type"] != "chat" || recs[0]["model_role"] != "chat-a" {
		t.Fatalf("records %v", recs)
	}
}

func TestMessagesStopReasonMapping(t *testing.T) {
	f := newFixture(t)
	for finish, want := range map[string]string{"stop": "end_turn", "length": "max_tokens", "tool_calls": "tool_use", "content_filter": "refusal"} {
		f.up1.set(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			writeTestJSON(w, 200, map[string]any{"model": "x", "choices": []any{map[string]any{"index": 0, "finish_reason": finish,
				"message": map[string]any{"role": "assistant", "content": "hi"}}}})
		})
		r := f.msgs(agentKey, msgsBody("chat-a"))
		m := r.json(t)
		if r.status != 200 || m["stop_reason"] != want {
			t.Errorf("%s: %d %s", finish, r.status, r.body)
		}
		// no usage in the reply: counted by estimate, never absent
		if u := m["usage"].(map[string]any); u["input_tokens"] == nil || u["output_tokens"] == nil {
			t.Errorf("usage %v", u)
		}
	}
}

func TestMessagesAuthRefusal(t *testing.T) {
	f := newFixture(t)
	for name, r := range map[string]reply{
		"no key":       f.msgs("", msgsBody("chat-a")),
		"wrong key":    f.msgs("not-a-key-0123456789abcdef0123456789", msgsBody("chat-a")),
		"wrong bearer": f.msgsAs("not-a-key-0123456789abcdef0123456789", "Authorization", msgsBody("chat-a")),
	} {
		if typ, _ := anthropicErr(t, r); r.status != 401 || typ != "authentication_error" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	// the telemetry key reads usage and calls no model; a key not granted the role is refused
	if r := f.msgs(telemetryKey, msgsBody("chat-a")); r.status != 403 {
		t.Errorf("telemetry: %d %s", r.status, r.body)
	}
	r := f.msgs(localKey, msgsBody("chat-a"))
	if typ, code := anthropicErr(t, r); r.status != 403 || typ != "permission_error" || code != "model_not_allowed" {
		t.Errorf("scope: %d %s", r.status, r.body)
	}
	if n := len(f.up1.calls()); n != 0 {
		t.Errorf("a refused call reached a backend: %d", n)
	}
}

func TestMessagesErrorShapes(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name   string
		body   any
		status int
		typ    string
		code   string
	}{
		{"unknown model", msgsBody("no-such-role"), 404, "not_found_error", "model_not_found"},
		{"no max_tokens", map[string]any{"model": "chat-a", "messages": msgsBody("x")["messages"]}, 400, "invalid_request_error", "invalid_request"},
		{"no messages", map[string]any{"model": "chat-a", "max_tokens": 5, "messages": []any{}}, 400, "invalid_request_error", "invalid_request"},
		{"image block", msgsBody("chat-a", "messages", []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "image", "source": map[string]any{"type": "base64", "data": "AA=="}}}}}), 400, "invalid_request_error", "unsupported_parameter"},
		{"server tool", msgsBody("chat-a", "tools", []any{map[string]any{"type": "web_search_20250305", "name": "web_search"}}), 400, "invalid_request_error", "unsupported_parameter"},
		{"embedding role", msgsBody("embed"), 400, "invalid_request_error", "wrong_model_kind"},
	}
	for _, c := range cases {
		r := f.msgs(agentKey, c.body)
		typ, code := anthropicErr(t, r)
		if r.status != c.status || typ != c.typ || code != c.code {
			t.Errorf("%s: %d %s %s: %s", c.name, r.status, typ, code, r.body)
		}
	}
	if r := f.do("POST", "/v1/messages", agentKey, "not json"); r.status != 400 {
		t.Errorf("not json: %d %s", r.status, r.body)
	} else if typ, _ := anthropicErr(t, r); typ != "invalid_request_error" {
		t.Errorf("not json: %s", r.body)
	}
	// every backend down: 502 in the Messages shape
	f.up1.set(status(503))
	f.up2.set(status(503))
	f.up3.set(status(503))
	if r := f.msgs(agentKey, msgsBody("chat-a")); r.status != 502 {
		t.Errorf("exhausted: %d %s", r.status, r.body)
	} else if typ, code := anthropicErr(t, r); typ != "api_error" || code != "upstream_unavailable" {
		t.Errorf("exhausted: %s", r.body)
	}
}

func TestMessagesRateLimitKeepsRetryAfter(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 3; i++ {
		if r := f.msgs(localKey, msgsBody("chat-b")); r.status != 200 {
			t.Fatalf("%d: %d %s", i, r.status, r.body)
		}
	}
	r := f.msgs(localKey, msgsBody("chat-b"))
	if typ, _ := anthropicErr(t, r); r.status != 429 || typ != "rate_limit_error" || r.header.Get("Retry-After") == "" {
		t.Fatalf("%d %v %s", r.status, r.header, r.body)
	}
}

func TestMessagesStream(t *testing.T) {
	f := newFixture(t)
	r := f.msgs(agentKey, msgsBody("chat-a", "stream", true))
	if r.status != 200 || !strings.HasPrefix(r.header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("%d %v %s", r.status, r.header, r.body)
	}
	names, data := sseEvents(t, r.body)
	want := []string{"message_start", "content_block_start", "content_block_delta", "content_block_delta", "content_block_delta",
		"content_block_stop", "message_delta", "message_stop"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("events %v\n%s", names, r.body)
	}
	if data[0]["message"].(map[string]any)["model"] != "chat-a" {
		t.Fatalf("message_start %v", data[0])
	}
	text := ""
	for _, d := range data {
		if d["type"] == "content_block_delta" {
			delta := d["delta"].(map[string]any)
			if delta["type"] != "text_delta" {
				t.Fatalf("delta %v", delta)
			}
			text += delta["text"].(string)
		}
	}
	if text != "hello from one " {
		t.Fatalf("text %q", text)
	}
	md := data[6]
	if md["delta"].(map[string]any)["stop_reason"] != "end_turn" || md["usage"].(map[string]any)["output_tokens"] != float64(7) ||
		md["usage"].(map[string]any)["input_tokens"] != float64(5) {
		t.Fatalf("message_delta %v", md)
	}
	if !f.up1.calls()[0].body["stream_options"].(map[string]any)["include_usage"].(bool) {
		t.Fatal("usage was not asked of the backend")
	}
	recs := f.records()
	if len(recs) != 1 || recs[0]["stream"] != true || recs[0]["input_tokens"] != float64(5) || recs[0]["output_tokens"] != float64(7) {
		t.Fatalf("records %v", recs)
	}
}

func TestMessagesStreamBrokenUpstreamEndsWithAnErrorEvent(t *testing.T) {
	f := newFixture(t)
	f.up1.set(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: "+string(mustJSON(map[string]any{"model": "m", "choices": []any{
			map[string]any{"index": 0, "delta": map[string]any{"content": "part"}}}}))+"\n\n")
		// no finish chunk, no [DONE]
	})
	r := f.msgs(agentKey, msgsBody("chat-a", "stream", true))
	names, _ := sseEvents(t, r.body)
	if names[0] != "message_start" || names[len(names)-1] != "error" {
		t.Fatalf("events %v", names)
	}
}

func chatToolReply(w http.ResponseWriter, _ *http.Request, body map[string]any) {
	model, _ := body["model"].(string)
	if body["stream"] == true {
		w.Header().Set("Content-Type", "text/event-stream")
		chunk := func(delta map[string]any, finish any) {
			_, _ = io.WriteString(w, "data: "+string(mustJSON(map[string]any{"model": model, "choices": []any{
				map[string]any{"index": 0, "delta": delta, "finish_reason": finish}}}))+"\n\n")
		}
		chunk(map[string]any{"content": "Looking."}, nil)
		chunk(map[string]any{"tool_calls": []any{map[string]any{"index": 0, "id": "call_1", "type": "function",
			"function": map[string]any{"name": "get_weather", "arguments": ""}}}}, nil)
		chunk(map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": `{"city":`}}}}, nil)
		chunk(map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": `"Paris"}`}}}}, nil)
		chunk(map[string]any{}, "tool_calls")
		_, _ = io.WriteString(w, "data: "+string(mustJSON(map[string]any{"model": model, "choices": []any{},
			"usage": map[string]any{"prompt_tokens": 11, "completion_tokens": 13}}))+"\n\ndata: [DONE]\n\n")
		return
	}
	writeTestJSON(w, 200, map[string]any{"model": model, "choices": []any{map[string]any{"index": 0, "finish_reason": "tool_calls",
		"message": map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{"id": "call_1", "type": "function",
			"function": map[string]any{"name": "get_weather", "arguments": `{"city":"Paris"}`}}}}}},
		"usage": map[string]any{"prompt_tokens": 11, "completion_tokens": 13}})
}

func weatherTools() []any {
	return []any{map[string]any{"name": "get_weather", "description": "Weather.",
		"input_schema": map[string]any{"type": "object", "properties": map[string]any{"city": map[string]any{"type": "string"}, "url": map[string]any{"type": "string"}}}}}
}

func TestMessagesToolUse(t *testing.T) {
	f := newFixture(t)
	f.up1.set(chatToolReply)
	// a conversation that already used a tool: tool_use in an assistant turn, tool_result in the next user turn
	body := msgsBody("chat-a", "tools", weatherTools(), "tool_choice", map[string]any{"type": "any"},
		"messages", []any{
			map[string]any{"role": "user", "content": "Weather in Paris?"},
			map[string]any{"role": "assistant", "content": []any{
				map[string]any{"type": "thinking", "thinking": "hmm", "signature": "s"},
				map[string]any{"type": "text", "text": "Checking."},
				map[string]any{"type": "tool_use", "id": "toolu_1", "name": "get_weather", "input": map[string]any{"city": "Paris"}}}},
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "toolu_1", "content": []any{map[string]any{"type": "text", "text": "12C"}}},
				map[string]any{"type": "text", "text": "Thanks, and now?"}}},
		})
	r := f.msgs(agentKey, body)
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	m := r.json(t)
	blocks := m["content"].([]any)
	tu := blocks[0].(map[string]any)
	if m["stop_reason"] != "tool_use" || len(blocks) != 1 || tu["type"] != "tool_use" || tu["id"] != "call_1" ||
		tu["name"] != "get_weather" || tu["input"].(map[string]any)["city"] != "Paris" {
		t.Fatalf("reply %s", r.body)
	}
	sent := f.up1.calls()[0].body
	fn := sent["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)
	if fn["name"] != "get_weather" || fn["parameters"].(map[string]any)["type"] != "object" || sent["tool_choice"] != "required" {
		t.Fatalf("tools %s", f.up1.calls()[0].raw)
	}
	msgs := sent["messages"].([]any)
	if len(msgs) != 4 {
		t.Fatalf("messages %v", msgs)
	}
	asst := msgs[1].(map[string]any)
	call := asst["tool_calls"].([]any)[0].(map[string]any)
	if asst["content"] != "Checking." || call["id"] != "toolu_1" || call["function"].(map[string]any)["arguments"] != `{"city":"Paris"}` {
		t.Fatalf("assistant turn %v", asst)
	}
	tool := msgs[2].(map[string]any)
	if tool["role"] != "tool" || tool["tool_call_id"] != "toolu_1" || tool["content"] != "12C" || msgs[3].(map[string]any)["content"] != "Thanks, and now?" {
		t.Fatalf("tool turn %v / %v", tool, msgs[3])
	}
}

func TestMessagesToolUseStream(t *testing.T) {
	f := newFixture(t)
	f.up1.set(chatToolReply)
	r := f.msgs(agentKey, msgsBody("chat-a", "stream", true, "tools", weatherTools()))
	names, data := sseEvents(t, r.body)
	want := "message_start,content_block_start,content_block_delta,content_block_stop,content_block_start,content_block_delta,content_block_delta,content_block_stop,message_delta,message_stop"
	if strings.Join(names, ",") != want {
		t.Fatalf("events %v\n%s", names, r.body)
	}
	start := data[4]["content_block"].(map[string]any)
	if data[4]["index"] != float64(1) || start["type"] != "tool_use" || start["id"] != "call_1" || start["name"] != "get_weather" {
		t.Fatalf("tool block %v", data[4])
	}
	json := data[5]["delta"].(map[string]any)["partial_json"].(string) + data[6]["delta"].(map[string]any)["partial_json"].(string)
	if json != `{"city":"Paris"}` {
		t.Fatalf("partial json %q", json)
	}
	if md := data[8]; md["delta"].(map[string]any)["stop_reason"] != "tool_use" || md["usage"].(map[string]any)["output_tokens"] != float64(13) {
		t.Fatalf("message_delta %v", md)
	}
}

func TestMessagesTLPNeverFailsOverToTheCloud(t *testing.T) {
	// chat-a is a role (ceiling green) whose fallback is a role that leaves the lab (clear ceiling); both of
	// its local deployments are down. A request labelled green is admitted by chat-a but must not fail over to
	// the cloud role; amber, red and no label (read as red) are above chat-a's ceiling and refused outright.
	// None reaches the cloud provider, on this route as on /v1/chat/completions (ADR-0038 d5). A clear
	// request does fail over, which shows the fallback is wired.
	edit := func(cfg map[string]any) {
		roles := cfg["roles"].(map[string]any)
		roles["chat-a"].(map[string]any)["fallbacks"] = []any{"cloud"}
		roles["chat-a"].(map[string]any)["leaves_lab"] = true
		roles["chat-a"].(map[string]any)["tlp_ceiling"] = "green"
		roles["cloud"].(map[string]any)["tlp_ceiling"] = "clear"
		cfg["keys"].([]any)[0].(map[string]any)["tlp_ceiling"] = "clear"
	}
	f := newFixture(t, edit)
	f.up1.set(status(503))
	f.up2.set(status(503))
	for _, label := range []string{"green", "TLP:GREEN"} {
		for _, stream := range []bool{false, true} {
			r := f.msgs(agentKey, msgsBody("chat-a", "stream", stream), "X-HNX-TLP", label)
			if typ, _ := anthropicErr(t, r); r.status != 502 || typ != "api_error" {
				t.Errorf("%s stream=%v: %d %s", label, stream, r.status, r.body)
			}
			if n := len(f.anth.calls()); n != 0 {
				t.Fatalf("%s stream=%v: a request labelled green reached the cloud provider (%d calls)", label, stream, n)
			}
		}
	}
	for _, hdr := range [][]string{{"X-HNX-TLP", "amber"}, {"X-HNX-TLP", "amber+strict"}, {"X-HNX-TLP", "red"}, {"X-HNX-TLP", "TLP:RED"}, {}} {
		r := f.msgs(agentKey, msgsBody("chat-a"), hdr...)
		if typ, code := anthropicErr(t, r); r.status != 403 || typ != "permission_error" || code != "tlp_refused" || len(f.anth.calls()) != 0 {
			t.Errorf("%v: %d %s (cloud calls %d)", hdr, r.status, r.body, len(f.anth.calls()))
		}
	}
	// clear fails over, and the answer comes back as a Messages reply
	r := f.msgs(agentKey, msgsBody("chat-a"), "X-HNX-TLP", "clear")
	if r.status != 200 || len(f.anth.calls()) != 1 || r.header.Get(HeaderAttemptedFallbacks) != "1" || r.json(t)["type"] != "message" {
		t.Fatalf("clear: %d %s", r.status, r.body)
	}
}

func TestMessagesTLPAboveCeilingIsRefusedAsAMessagesError(t *testing.T) {
	// the cloud role itself, asked for directly with a red label, is refused before any backend
	f := newFixture(t, func(cfg map[string]any) {
		roleOf(cfg, "cloud")["tlp_ceiling"] = "clear"
		cfg["keys"].([]any)[0].(map[string]any)["tlp_ceiling"] = "red"
	})
	r := f.msgs(agentKey, msgsBody("cloud"), "X-HNX-TLP", "red")
	if typ, code := anthropicErr(t, r); r.status != 403 || typ != "permission_error" || code != "tlp_refused" || len(f.anth.calls()) != 0 {
		t.Fatalf("%d %s", r.status, r.body)
	}
}

func TestMessagesFailsOverToClaudeInMessagesShape(t *testing.T) {
	f := newFixture(t, func(cfg map[string]any) {
		roleOf(cfg, "chat-a")["fallbacks"] = []any{"cloud"}
		roleOf(cfg, "chat-a")["leaves_lab"] = true
		roleOf(cfg, "chat-a")["tlp_ceiling"] = "green"
		roleOf(cfg, "cloud")["tlp_ceiling"] = "clear"
		cfg["keys"].([]any)[0].(map[string]any)["tlp_ceiling"] = "clear"
	})
	f.up1.set(status(503))
	f.up2.set(status(503))
	r := f.msgs(agentKey, msgsBody("chat-a", "stream", true), "X-HNX-TLP", "clear")
	names, _ := sseEvents(t, r.body)
	if r.status != 200 || names[0] != "message_start" || names[len(names)-1] != "message_stop" || r.header.Get(HeaderAttemptedFallbacks) != "1" {
		t.Fatalf("%d %v %s", r.status, r.header, r.body)
	}
	// tools cannot go to the cloud deployment (docs/gateway.md): the cloud is skipped, never sent a request
	// that silently lost its tools
	calls := len(f.anth.calls())
	r = f.msgs(agentKey, msgsBody("chat-a", "tools", weatherTools()), "X-HNX-TLP", "clear")
	if typ, _ := anthropicErr(t, r); r.status != 502 || typ != "api_error" || len(f.anth.calls()) != calls {
		t.Fatalf("tools to cloud: %d %s", r.status, r.body)
	}
}

func TestMessagesCountTokensAndModels(t *testing.T) {
	f := newFixture(t)
	req, _ := http.NewRequest("POST", f.gw.URL+"/v1/messages/count_tokens", strings.NewReader(`{}`))
	req.Header.Set("x-api-key", agentKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if r := (reply{resp.StatusCode, resp.Header, data}); r.status != 501 {
		t.Fatalf("count_tokens %d %s", r.status, r.body)
	} else if typ, code := anthropicErr(t, r); typ != "api_error" || code != "not_implemented" {
		t.Fatalf("count_tokens %s", r.body)
	}
	// models: the Messages listing for a caller that sends anthropic-version, the OpenAI one otherwise
	req, _ = http.NewRequest("GET", f.gw.URL+"/v1/models", nil)
	req.Header.Set("x-api-key", agentKey)
	req.Header.Set("anthropic-version", "2023-06-01")
	resp, _ = http.DefaultClient.Do(req)
	data, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	var list struct {
		Data    []map[string]any `json:"data"`
		HasMore bool             `json:"has_more"`
	}
	_ = json.Unmarshal(data, &list)
	ids := []string{}
	for _, m := range list.Data {
		if m["type"] != "model" {
			t.Fatalf("listing %s", data)
		}
		ids = append(ids, m["id"].(string))
	}
	if resp.StatusCode != 200 || list.HasMore || strings.Join(ids, ",") != "chat-a,chat-b,cloud" { // embed is not a chat role
		t.Fatalf("models %d %s", resp.StatusCode, data)
	}
	if r := f.do("GET", "/v1/models", agentKey, nil); r.json(t)["object"] != "list" {
		t.Fatalf("the OpenAI listing changed: %s", r.body)
	}
	// x-api-key is not accepted by the OpenAI routes
	req, _ = http.NewRequest("POST", f.gw.URL+"/v1/chat/completions", bytes.NewReader(mustJSON(chatBody("chat-a"))))
	req.Header.Set("x-api-key", agentKey)
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("x-api-key on the chat route: %d", resp.StatusCode)
	}
}
