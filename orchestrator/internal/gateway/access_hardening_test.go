// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"
)

// F29: a top-level value that does not decode into a generic tree (an out-of-range number) used
// to be skipped by the URL scan, so its image_url part reached a local backend.
func TestGatewayURLPartBesideAnUnrepresentableNumberIsRefused(t *testing.T) {
	f := newFixture(t)
	for name, body := range map[string]string{
		"1e999 beside the part": `{"model":"chat-b","messages":[{"role":"user","content":[{"type":"image_url",` +
			`"image_url":{"url":"http://metadata.example.invalid/"},"x":1e999}]}]}`,
		"1e999 in another field": `{"model":"chat-b","messages":[{"role":"user","content":"x"}],"extra":[1e999,` +
			`{"type":"image_url"}]}`,
		"in tools": `{"model":"chat-b","messages":[{"role":"user","content":"x"}],"tools":[{"x":1e999,` +
			`"function":{"url":"http://metadata.example.invalid/"}}]}`,
	} {
		r := f.do("POST", "/v1/chat/completions", agentKey, body)
		if _, code := r.errCode(t); r.status != 400 || code != "unsupported_parameter" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if n := len(f.up3.calls()); n != 0 {
		t.Fatalf("a URL part reached a local backend (%d calls)", n)
	}
	// a number out of float64 range without a URL is still an ordinary request
	ok := `{"model":"chat-b","messages":[{"role":"user","content":"x"}],"logit_bias":{"1":1e999}}`
	if r := f.do("POST", "/v1/chat/completions", agentKey, ok); r.status != 200 {
		t.Errorf("no URL: %d %s", r.status, r.body)
	}
}

// F6: the URL scan never builds a tree for a large field, and a body nested past the scan's depth
// fails closed rather than recursing.
func TestGatewayURLScanIsBoundedAndFailsClosed(t *testing.T) {
	deep := strings.Repeat("[", 5000) + strings.Repeat("]", 5000)
	if got := streamURLPart([]byte(deep)); got == "" {
		t.Error("a body nested past the scan depth was passed")
	}
	if got := streamURLPart([]byte(`[{"a":{"b_url":"x"}}]`)); got != "b_url" {
		t.Errorf("nested _url key: %q", got)
	}
	if got := streamURLPart([]byte(`[{"type":"audio_url"}]`)); got != "audio_url" {
		t.Errorf("part type: %q", got)
	}
	if got := streamURLPart([]byte(`[{"type":"text","text":"url"}]`)); got != "" {
		t.Errorf("plain text: %q", got)
	}
	big := `[` + strings.Repeat(`{},`, 1<<20) + `{}]` // ~3 MiB of tiny objects
	if got := toolsURLPart([]byte(`[` + big + `]`)); got != "(undecodable)" {
		t.Errorf("an oversized tools value was decoded: %q", got)
	}
}

// F6: the bytes of all request bodies in flight are budgeted; over the budget a caller is refused
// before its body is read, and the budget is given back when the call ends.
func TestGatewayRequestBodiesAreBudgeted(t *testing.T) {
	small := int64(1000)
	f := newFixtureOpts(t, func(o *Options) { o.MaxBodyBytesInFlight = small * bodyMemFactor })
	body := chatBody("chat-b")
	big := `{"model":"chat-b","messages":[{"role":"user","content":"` + strings.Repeat("a", 2000) + `"}]}`
	r := f.do("POST", "/v1/chat/completions", agentKey, big)
	if _, code := r.errCode(t); r.status != 503 || code != "overloaded" {
		t.Fatalf("a body over the budget: %d %s", r.status, r.body)
	}
	if n := len(f.up3.calls()); n != 0 {
		t.Fatalf("the refused call reached a backend (%d)", n)
	}
	// the budget is not leaked: two calls that fit run one after the other
	for i := 0; i < 3; i++ {
		if r := f.do("POST", "/v1/chat/completions", agentKey, body); r.status != 200 {
			t.Fatalf("call %d: %d %s", i, r.status, r.body)
		}
	}
}

// F65: llama-server reads n_predict in place of max_tokens, so a call that reserved one token could
// generate a whole context. The field is not forwarded.
func TestGatewayEngineLengthFieldsAreNotForwarded(t *testing.T) {
	f := newFixture(t)
	body := map[string]any{"model": "chat-b", "max_tokens": 1, "n_predict": -1,
		"messages": []any{map[string]any{"role": "user", "content": "x"}}}
	if r := f.do("POST", "/v1/chat/completions", agentKey, body); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	calls := f.up3.calls()
	if len(calls) != 1 {
		t.Fatalf("calls: %d", len(calls))
	}
	if _, has := calls[0].body["n_predict"]; has {
		t.Errorf("n_predict reached the backend: %s", calls[0].raw)
	}
	if calls[0].body["max_tokens"] != float64(1) {
		t.Errorf("max_tokens changed: %s", calls[0].raw)
	}
}
