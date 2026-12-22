// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	roleChunk = `{"choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}],"error":null}`
	textChunk = `{"choices":[{"index":0,"delta":{"content":"partial"}}]}`
	stopChunk = `{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`
	ramError  = `{"error":{"message":"engine reported RAM critical (710 MiB free < 1024 MiB hard floor): request stopped","type":"server_error"}}`
	usageZero = `{"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":0,"total_tokens":5}}`
)

// events answers 200 with an event stream of the given data payloads and then ends it. A payload
// that begins "event:" is written as it is.
func events(data ...string) func(http.ResponseWriter, *http.Request, map[string]any) {
	return func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, d := range data {
			if !strings.HasPrefix(d, "event:") {
				d = "data: " + d
			}
			fmt.Fprintf(w, "%s\n\n", d)
		}
	}
}

func (f *fixture) streamChat(extra ...any) reply {
	f.t.Helper()
	return f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", append([]any{"stream", true}, extra...)...))
}

func streamSeries(name, deployment string) string {
	return name + `{deployment="` + deployment + `",role="chat-a"}`
}

func TestStreamWithoutAnAnswerFailsOverToTheNextDeployment(t *testing.T) {
	for _, c := range []struct {
		name string
		data []string
	}{
		{"role only, then the end", []string{roleChunk}},
		{"role only, then [DONE]", []string{roleChunk, "[DONE]"}},
		{"role only, then an error", []string{roleChunk, ramError}},
		{"role only, then an error and [DONE]", []string{roleChunk, ramError, "[DONE]"}},
		{"role only, then a named error event", []string{roleChunk, "event: error\ndata: " + `{"message":"boom"}`}},
		{"a finish_reason of error", []string{roleChunk, `{"choices":[{"index":0,"delta":{},"finish_reason":"error"}]}`, "[DONE]"}},
		{"a stop with nothing and no usage", []string{roleChunk, stopChunk, "[DONE]"}},
		{"role only, then garbage", []string{roleChunk, "<<garbage>>"}},
		{"empty delta values", []string{`{"choices":[{"index":0,"delta":{"role":"assistant","content":null,"tool_calls":[],"reasoning_content":""}}]}`, "[DONE]"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.up1.set(events(c.data...))
			r := f.streamChat()
			if r.status != 200 || len(f.up2.calls()) != 1 || !strings.Contains(string(r.body), "two") ||
				strings.Contains(string(r.body), "error\":{") || strings.Count(string(r.body), `"role":"assistant","content":""`) != 0 {
				t.Fatalf("%d calls %d %s", r.status, len(f.up2.calls()), r.body)
			}
			rec := f.records()[0]
			if rec["deployment"] != "chat-a-2" || rec["status"] != 200.0 || rec["output_tokens"] != 7.0 {
				t.Fatalf("record %v", rec)
			}
			got := f.scrape(adminKey)
			if got[streamSeries(metricEmpty, "chat-a-1")] != 1 || got[att("chat-a", "chat-a-1", attemptFailed)] != 1 {
				t.Fatalf("metrics %v", got)
			}
		})
	}
}

// A model may answer with nothing, or with no text: none of these is a failure.
func TestStreamThatIsAnAnswerIsNotFailedOver(t *testing.T) {
	delta := func(d, finish string) string {
		return `{"choices":[{"index":0,"delta":` + d + `,"finish_reason":` + finish + `}]}`
	}
	for _, c := range []struct {
		name string
		data []string
		want string
	}{
		{"nothing, with usage", []string{roleChunk, stopChunk, usageZero, "[DONE]"}, `"finish_reason":"stop"`},
		{"nothing, max_tokens ran out, no usage", []string{roleChunk, delta("{}", `"length"`), "[DONE]"}, `"finish_reason":"length"`},
		{"nothing, content filter", []string{roleChunk, delta("{}", `"content_filter"`), "[DONE]"}, "content_filter"},
		{"a tool call only", []string{roleChunk, delta(`{"tool_calls":[{"index":0,"id":"c1","function":{"name":"f","arguments":"{}"}}]}`, "null"),
			delta("{}", `"tool_calls"`), "[DONE]"}, `"name":"f"`},
		{"reasoning only", []string{roleChunk, delta(`{"reasoning_content":"hmm"}`, "null"), stopChunk, "[DONE]"}, "hmm"},
		{"complete, with no [DONE]", []string{textChunk, stopChunk}, "partial"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.up1.set(events(c.data...))
			r := f.streamChat()
			data := sseData(r.body)
			if r.status != 200 || len(f.up2.calls()) != 0 || !strings.Contains(string(r.body), c.want) ||
				data[len(data)-1] != "[DONE]" {
				t.Fatalf("%d calls %d %s", r.status, len(f.up2.calls()), r.body)
			}
			if rec := f.records()[0]; rec["deployment"] != "chat-a-1" || rec["status"] != 200.0 || rec["error_code"] != nil {
				t.Fatalf("record %v", rec)
			}
		})
	}
}

func TestStreamFailingAfterContentReachesTheCallerAsAnError(t *testing.T) {
	for _, c := range []struct {
		name   string
		data   []string
		reason string
	}{
		{"an error event", []string{textChunk, ramError, "[DONE]"}, "RAM critical"},
		{"the end without a finish_reason", []string{textChunk}, "ended before it was complete"},
		{"garbage", []string{textChunk, "<<garbage>>"}, "not JSON"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.up1.set(events(c.data...))
			r := f.streamChat()
			data := sseData(r.body)
			if r.status != 200 || len(f.up2.calls()) != 0 || !strings.Contains(data[0], "partial") ||
				!strings.Contains(data[len(data)-1], codeStreamBroken) || strings.Contains(string(r.body), "[DONE]") ||
				strings.Contains(string(r.body), "RAM") {
				t.Fatalf("%d calls %d %s", r.status, len(f.up2.calls()), r.body)
			}
			rec := f.records()[0]
			why, _ := rec["upstream_error"].(string)
			if rec["status"] != 502.0 || rec["error_code"] != codeStreamBroken || rec["cost_usd"] != nil ||
				!strings.Contains(why, "chat-a-1") || !strings.Contains(why, c.reason) {
				t.Fatalf("record %v", rec)
			}
			got := f.scrape(adminKey)
			if got[streamSeries(metricBroken, "chat-a-1")] != 1 || got[streamSeries(metricEmpty, "chat-a-1")] != 0 ||
				got[req("chat-a", outcomeError)] != 1 {
				t.Fatalf("metrics %v", got)
			}
		})
	}
}

func TestStreamFailingAfterContentIsAnErrorEventOnTheMessagesRoute(t *testing.T) {
	f := newFixture(t)
	f.up1.set(events(textChunk, ramError))
	r := f.do("POST", "/v1/messages", agentKey, map[string]any{"model": "chat-a", "max_tokens": 16, "stream": true,
		"messages": []any{map[string]any{"role": "user", "content": "hi"}}})
	body := string(r.body)
	if !strings.Contains(body, "partial") || !strings.Contains(body, "event: error") || strings.Contains(body, "message_stop") {
		t.Fatalf("%d %s", r.status, body)
	}
}

func TestEveryDeploymentEmptyIsA502ThatNamesTheReason(t *testing.T) {
	f := newFixture(t)
	for _, u := range []*upstream{f.up1, f.up2, f.up3} {
		u.set(events(roleChunk, ramError))
	}
	r := f.streamChat()
	if _, code := r.errCode(t); r.status != 502 || code != "upstream_unavailable" || strings.Contains(string(r.body), "RAM") {
		t.Fatalf("%d %s", r.status, r.body)
	}
	rec := f.records()[0]
	why, _ := rec["upstream_error"].(string)
	if rec["status"] != 502.0 || rec["deployment"] != nil || !strings.Contains(why, "chat-b-1") || !strings.Contains(why, "RAM critical") {
		t.Fatalf("record %v", rec)
	}
}

func TestADeploymentRestsAfterAnEmptyStream(t *testing.T) {
	f := newFixture(t)
	call := func(want string) {
		t.Helper()
		if r := f.streamChat(); r.status != 200 || !strings.Contains(string(r.body), want) {
			t.Fatalf("%d %s", r.status, r.body)
		}
		f.waitIdle()
	}
	resting := func() float64 { return f.scrape(adminKey)[streamSeries(metricResting, "chat-a-1")] }
	good := openAIBackend("hello from one")
	call("one")
	if resting() != 0 {
		t.Fatal("resting after a whole reply")
	}
	f.up1.set(events(roleChunk))
	call("two") // one empty stream is enough
	if n := len(f.up1.calls()); n != 2 || resting() != 1 {
		t.Fatalf("%d calls, resting %v", n, resting())
	}
	call("two")
	if n := len(f.up1.calls()); n != 2 {
		t.Fatalf("a resting deployment was tried first: %d calls", n)
	}
	// it is still asked when the others fail, before the fallback role; the rest goes on
	f.up1.set(good)
	f.up2.set(status(503))
	call("one")
	if len(f.up3.calls()) != 0 || resting() != 1 {
		t.Fatalf("fallback calls %d, resting %v", len(f.up3.calls()), resting())
	}
	// after the rest it takes traffic again
	f.up2.set(openAIBackend("hello from two"))
	f.clock.Advance(emptyStreamRest + time.Second)
	if resting() != 0 {
		t.Fatal("still resting after the rest")
	}
	call("one")
}

// A classifier's reply with no output tokens, and a non-streamed reply with no content, are
// answers: neither fails over nor rests anything.
func TestRepliesThatAreNotStreamsAreNeverJudgedEmpty(t *testing.T) {
	f := newFixture(t)
	f.up1.set(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		writeTestJSON(w, 200, map[string]any{"object": "chat.completion",
			"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": ""}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 5, "completion_tokens": 0}})
	})
	for i := 0; i < 2; i++ {
		if r := f.chat(agentKey, "chat-a"); r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
	got := f.scrape(adminKey)
	if len(f.up1.calls()) != 2 || len(f.up2.calls()) != 0 || got[streamSeries(metricResting, "chat-a-1")] != 0 ||
		got[streamSeries(metricEmpty, "chat-a-1")] != 0 {
		t.Fatalf("calls %d/%d metrics %v", len(f.up1.calls()), len(f.up2.calls()), got)
	}
}

// A caller that hangs up before the first content says nothing about the deployment.
func TestCallerHangingUpBeforeContentIsNotAnEmptyStream(t *testing.T) {
	f := newFixture(t)
	asked := make(chan struct{})
	f.up1.set(func(w http.ResponseWriter, r *http.Request, b map[string]any) {
		events(roleChunk)(w, r, b)
		_ = http.NewResponseController(w).Flush()
		close(asked)
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, f.gw.URL+"/v1/chat/completions",
		strings.NewReader(string(mustJSON(chatBody("chat-a", "stream", true)))))
	req.Header.Set("Authorization", "Bearer "+agentKey)
	go func() { <-asked; cancel() }()
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatal("the caller was answered before any content")
	}
	rec := f.records()
	if len(rec) != 1 || rec[0]["status"] != float64(statusClientGone) {
		t.Fatalf("record %v", rec)
	}
	if got := f.scrape(adminKey); got[streamSeries(metricEmpty, "chat-a-1")] != 0 {
		t.Fatalf("metrics %v", got)
	}
}

func TestAnthropicStreamWithoutAnAnswer(t *testing.T) {
	const (
		start = `{"type":"message_start","message":{"id":"m1","usage":{"input_tokens":3,"output_tokens":0}}}`
		text  = `{"type":"content_block_delta","delta":{"type":"text_delta","text":"partial"}}`
		ended = `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":0}}`
		stop  = `{"type":"message_stop"}`
		boom  = `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`
	)
	for _, c := range []struct {
		name   string
		data   []string
		status float64
		code   any
	}{
		{"start, then an error", []string{start, boom}, 502, "upstream_unavailable"},
		{"start, then the end", []string{start}, 502, "upstream_unavailable"},
		{"stop with no stop_reason", []string{start, stop}, 502, "upstream_unavailable"},
		{"an empty answer", []string{start, ended, stop}, 200, nil},
		{"text, then an error", []string{start, text, boom}, 502, codeStreamBroken},
		{"text, then the end", []string{start, text}, 502, codeStreamBroken},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.anth.set(events(c.data...))
			r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("cloud", "stream", true), "X-HNX-TLP", "clear")
			rec := f.records()[0]
			if rec["status"] != c.status || rec["error_code"] != c.code {
				t.Fatalf("record %v body %s", rec, r.body)
			}
			if done := strings.Contains(string(r.body), "[DONE]"); done != (c.status == 200) {
				t.Fatalf("[DONE] %v: %s", done, r.body)
			}
		})
	}
}

// held answers one role chunk, lets then act, and ends with data.
func held(then func(r *http.Request), data ...string) func(http.ResponseWriter, *http.Request, map[string]any) {
	return func(w http.ResponseWriter, r *http.Request, b map[string]any) {
		events(roleChunk)(w, r, b)
		_ = http.NewResponseController(w).Flush()
		then(r)
		events(data...)(w, r, b)
	}
}

func TestAStreamSilentPastTheTimeoutBeforeContentFailsOver(t *testing.T) {
	f := newFixtureOpts(t, func(o *Options) { o.UpstreamTimeout = 100 * time.Millisecond })
	f.up1.set(held(func(r *http.Request) { <-r.Context().Done() }))
	f.up2.set(events(textChunk, stopChunk, "[DONE]"))
	f.up3.set(events(textChunk, stopChunk, "[DONE]"))
	r := f.streamChat()
	if r.status != 200 || len(f.up2.calls()) != 1 || !strings.Contains(string(r.body), "partial") {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if got := f.scrape(adminKey); got[streamSeries(metricEmpty, "chat-a-1")] != 1 {
		t.Fatalf("metrics %v", got)
	}
}

// The reason on the record is the gateway's own: a transport error's text can hold addresses.
func TestAConnectionCutMidStreamIsNamedWithoutAddresses(t *testing.T) {
	f := newFixture(t)
	f.up1.set(held(func(*http.Request) { panic(http.ErrAbortHandler) }))
	f.up2.set(status(503))
	f.up3.set(status(503))
	f.streamChat()
	why, _ := f.records()[0]["upstream_error"].(string)
	if why != "deployment chat-a-1: the connection closed mid-stream" {
		t.Fatalf("%q", why)
	}
}

func TestContentlessChunksAreNotHeldForEver(t *testing.T) {
	progress := `{"choices":[],"prompt_progress":{"processed":1}}`
	for name, wait := range map[string]time.Duration{"too long": maxHold, "too much": 0} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			last := progress
			if wait == 0 {
				last = `{"choices":[],"prompt_progress":"` + strings.Repeat("x", maxHeldBytes) + `"}`
			}
			f.up1.set(held(func(*http.Request) {
				time.Sleep(250 * time.Millisecond) // the gateway reads the first chunk
				f.clock.Advance(wait)
			}, last, ramError))
			r := f.streamChat()
			// passed on, so the failure is one after the commit
			if r.status != 200 || len(f.up2.calls()) != 0 || !strings.Contains(string(r.body), codeStreamBroken) {
				t.Fatalf("%d calls %d %.200s", r.status, len(f.up2.calls()), r.body)
			}
		})
	}
}

func TestCallerHangingUpOnAHeldStreamIsChargedWhatWasUsed(t *testing.T) {
	f := newFixture(t, func(cfg map[string]any) {
		cfg["keys"].([]any)[0].(map[string]any)["limits"] = map[string]any{"window_s": 60, "max_requests": nil, "max_tokens": 9000}
	})
	asked := make(chan struct{})
	f.up1.set(held(func(r *http.Request) {
		time.Sleep(250 * time.Millisecond) // the gateway reads the first chunk
		close(asked)
		<-r.Context().Done()
	}))
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, f.gw.URL+"/v1/chat/completions",
		strings.NewReader(string(mustJSON(chatBody("chat-a", "stream", true)))))
	req.Header.Set("Authorization", "Bearer "+agentKey)
	go func() { <-asked; cancel() }()
	if resp, err := http.DefaultClient.Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("the caller was answered before any content")
	}
	f.records()
	// the role's context (8192) is reserved for a call with no max_tokens: charged in full, a
	// second such call would not fit this key's 9000
	f.up1.set(events(textChunk, stopChunk, "[DONE]"))
	if r := f.streamChat(); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
}

func TestADecisionWithNoOutputTokensIsAnAnswer(t *testing.T) {
	f := decisionExtrasFixture(t)
	f.up3.set(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		writeTestJSON(w, 200, map[string]any{"answers": map[string]any{"q1": map[string]any{"type": "noul", "noul": 0.5}},
			"usage": map[string]any{"input_tokens": 31, "output_tokens": 0}})
	})
	if r := f.do("POST", "/v1/systemone", agentKey, systemoneBody("decide")); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	rec := f.records()[0]
	got := f.scrape(adminKey)
	if rec["status"] != 200.0 || rec["output_tokens"] != 0.0 || rec["deployment"] != "decide-1" ||
		got[metricResting+`{deployment="decide-1",role="decide"}`] != 0 || len(f.up2.calls()) != 0 {
		t.Fatalf("record %v", rec)
	}
}

// Past the hold, a stream that ends in order with no answer is still not a clean empty reply.
func TestAStreamPassedOnThatEndsWithNoAnswerIsBroken(t *testing.T) {
	for name, end := range map[string][]string{"no finish_reason": {"[DONE]"}, "a stop with no usage": {stopChunk, "[DONE]"}} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.up1.set(held(func(*http.Request) {
				time.Sleep(250 * time.Millisecond) // the gateway reads the first chunk
				f.clock.Advance(maxHold)
			}, append([]string{`{"choices":[],"prompt_progress":{"processed":1}}`}, end...)...))
			r := f.streamChat()
			if !strings.Contains(string(r.body), codeStreamBroken) || strings.Contains(string(r.body), "[DONE]") {
				t.Fatalf("%s", r.body)
			}
			if rec := f.records()[0]; rec["status"] != 502.0 {
				t.Fatalf("record %v", rec)
			}
		})
	}
}

func TestMessagesStreamTakesANullErrorAsNone(t *testing.T) {
	f := newFixture(t)
	f.up1.set(events(textChunk, stopChunk, `{"choices":[],"error":null,"usage":{"prompt_tokens":5,"completion_tokens":1}}`, "[DONE]"))
	r := f.do("POST", "/v1/messages", agentKey, map[string]any{"model": "chat-a", "max_tokens": 16, "stream": true,
		"messages": []any{map[string]any{"role": "user", "content": "hi"}}})
	if !strings.Contains(string(r.body), "message_stop") || strings.Contains(string(r.body), "event: error") {
		t.Fatalf("%s", r.body)
	}
}
