// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

// The first agent run on the local model failed as a bare "upstream_rejected": the backend had said
// that reasoning_effort "medium" is not supported, and nothing the gateway kept named it. The usage
// record and the caller's envelope now carry what is safe of it (upstream_error.go).

func rejectingBackend(code int, doc map[string]any) func(http.ResponseWriter, *http.Request, map[string]any) {
	return func(w http.ResponseWriter, _ *http.Request, _ map[string]any) { writeTestJSON(w, code, doc) }
}

func TestUpstreamRejectedRecordsTheUpstreamsErrorFieldsAndTellsTheCallerOnlyIdentifiers(t *testing.T) {
	f := newFixture(t)
	f.up1.set(rejectingBackend(400, map[string]any{"error": map[string]any{
		"message": `reasoning_effort "medium" is not supported by the chat template, supported levels: low, high, xhigh`,
		"type":    "BadRequestError", "code": 400, "param": "reasoning_effort"}}))
	r := f.chat(agentKey, "chat-a", "X-HNX-Tag", "probe-1")
	if r.status != 400 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if _, code := r.errCode(t); code != "upstream_rejected" {
		t.Fatalf("code %q: %s", code, r.body)
	}
	msg := r.json(t)["error"].(map[string]any)["message"].(string)
	if want := "upstream rejected the request (status 400, type BadRequestError, code 400, param reasoning_effort)"; msg != want {
		t.Fatalf("the caller's message is %q, want %q", msg, want)
	}
	if strings.Contains(msg, "supported levels") {
		t.Fatalf("the upstream's free text reached the caller: %q", msg)
	}
	var rec map[string]any
	for _, x := range f.records() {
		if x["error_code"] == "upstream_rejected" {
			rec = x
		}
	}
	if rec == nil {
		t.Fatal("no upstream_rejected record")
	}
	got, _ := rec["upstream_error"].(string)
	for _, want := range []string{"code=400", "param=reasoning_effort", `reasoning_effort "medium" is not supported`, "low, high, xhigh"} {
		if !strings.Contains(got, want) {
			t.Fatalf("upstream_error %q lacks %q", got, want)
		}
	}
}

func TestUpstreamErrorIsOnlyOnTheRefusedCallsRecord(t *testing.T) {
	f := newFixture(t)
	f.chat(agentKey, "chat-a") // served
	f.up1.set(status(400))
	f.chat(agentKey, "chat-a")
	var with, without int
	for _, x := range f.records() {
		if _, ok := x["upstream_error"]; ok {
			with++
			if x["error_code"] != "upstream_rejected" {
				t.Fatalf("upstream_error on %v", x)
			}
		} else {
			without++
		}
	}
	if with != 1 || without != 1 {
		t.Fatalf("with %d without %d", with, without)
	}
}

func TestUpstreamErrorExcerptHoldsNoRequestContentOrCredential(t *testing.T) {
	f := newFixture(t)
	key := "sk-" + strings.Repeat("a1B2c3D4", 6)
	f.up1.set(rejectingBackend(422, map[string]any{"error": map[string]any{
		"message": "bad value; Authorization: Bearer " + key + " at https://user:pw@backend.example.internal/v1?k=" + key +
			" and an opaque run " + strings.Repeat("Z9", 30) + "\x00\x1b[31m then" + strings.Repeat(" very long text", 80),
		"code": "bad value with spaces and \"quotes\"", "type": "invalid_request_error"}}))
	r := f.chat(agentKey, "chat-a")
	if r.status != 422 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if strings.Contains(string(r.body), "spaces") || strings.Contains(string(r.body), key) {
		t.Fatalf("free text or a key reached the caller: %s", r.body)
	}
	var got string
	for _, x := range f.records() {
		got, _ = x["upstream_error"].(string)
	}
	if got == "" {
		t.Fatal("no excerpt recorded")
	}
	for _, bad := range []string{key, "user:pw", "backend.example.internal", "Z9Z9Z9Z9", "\x00", "\x1b"} {
		if strings.Contains(got, bad) {
			t.Fatalf("excerpt %q holds %q", got, bad)
		}
	}
	if len(got) > maxExcerptBytes || !utf8.ValidString(got) || strings.ContainsAny(got, "\n\r") {
		t.Fatalf("excerpt is %d bytes, valid %v: %q", len(got), utf8.ValidString(got), got)
	}
}

func TestUpstreamErrorOfAReplyThatIsNotJSONIsItsSizeAndNothingElse(t *testing.T) {
	f := newFixture(t)
	f.up1.set(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte("<html>PROMPT-SENTINEL-1f4e raw body</html>"))
	})
	r := f.chat(agentKey, "chat-a")
	if r.status != 400 || strings.Contains(string(r.body), "SENTINEL") {
		t.Fatalf("%d %s", r.status, r.body)
	}
	var got string
	for _, x := range f.records() {
		got, _ = x["upstream_error"].(string)
	}
	if got != "the reply is not JSON (42 bytes)" || strings.Contains(got, "SENTINEL") {
		t.Fatalf("excerpt %q", got)
	}
}

func TestReadUpstreamErrorShapes(t *testing.T) {
	for _, c := range []struct {
		name, body, want string
	}{
		{"openai envelope", `{"error":{"message":"m","type":"t","code":"c","param":"p"}}`, "type=t code=c param=p message=m"},
		{"numeric code", `{"error":{"code":400,"message":"m"}}`, "code=400 message=m"},
		{"error as a string", `{"error":"plain words"}`, "message=plain words"},
		{"fastapi detail", `{"detail":"nope"}`, "message=nope"},
		{"detail as a list is not read", `{"detail":[{"loc":["body"],"msg":"x"}]}`, "the reply names no error"},
		{"empty object", `{}`, "the reply names no error"},
		{"a JSON array", `[1]`, "the reply is not JSON (3 bytes)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := readUpstreamError(strings.NewReader(c.body)).excerpt(); got != c.want {
				t.Fatalf("%q, want %q", got, c.want)
			}
		})
	}
	if got := readUpstreamError(strings.NewReader(strings.Repeat("x", 1<<20))); got.size > maxErrBodyBytes+1 {
		t.Fatalf("read %d bytes", got.size)
	}
}

func TestUpstreamsConfiguredKeyIsRemovedFromTheExcerpt(t *testing.T) {
	got := readUpstreamError(strings.NewReader(`{"error":{"message":"bad key hunter2-hunter2 given"}}`)).excerpt("hunter2-hunter2")
	if strings.Contains(got, "hunter2") || !strings.Contains(got, "[redacted]") {
		t.Fatalf("%q", got)
	}
}

// A request over the model's window has its own code, so that an agent run can be typed
// ContextExceeded on the gateway's record (ADR-0051 decision 16); every other refusal keeps
// upstream_rejected.
func TestARefusalForTheContextWindowHasItsOwnCode(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		err    map[string]any
		want   string
	}{
		{"the code itself", 400, map[string]any{"code": "context_length_exceeded", "message": "too long"}, "context_length_exceeded"},
		{"an engine's own type", 400, map[string]any{"code": 400, "type": "exceed_context_size_error", "message": "too long"}, "context_length_exceeded"},
		{"the size of the available context", 400, map[string]any{"message": "request (9000 tokens) exceeds the available context size (4096 tokens), try increasing it"}, "context_length_exceeded"},
		{"the maximum context length", 400, map[string]any{"message": "This model's maximum context length is 4096 tokens. However, you requested 5000 tokens."}, "context_length_exceeded"},
		{"no room to answer", 400, map[string]any{"message": "request exceeds the context window: prompt (134224 tokens) leaves no room to answer in the context (131072)"}, "context_length_exceeded"},
		{"a prompt too long, with its tokens", 400, map[string]any{"type": "invalid_request_error", "message": "prompt is too long: 210000 tokens > 200000 maximum"}, "context_length_exceeded"},
		{"the maximum model length", 400, map[string]any{"message": "The decoder prompt (length 5000) is longer than the maximum model length of 4096."}, "context_length_exceeded"},
		{"another 400", 400, map[string]any{"message": "reasoning_effort is not supported in this context", "param": "reasoning_effort"}, "upstream_rejected"},
		{"a long parameter", 400, map[string]any{"message": "prompt is too long"}, "upstream_rejected"},
		{"the words on another status", 404, map[string]any{"message": "maximum context length"}, "upstream_rejected"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.up1.set(rejectingBackend(c.status, map[string]any{"error": c.err}))
			r := f.chat(agentKey, "chat-a")
			if _, code := r.errCode(t); r.status != c.status || code != c.want {
				t.Fatalf("%d %q, want %d %q: %s", r.status, code, c.status, c.want, r.body)
			}
			if rec := f.records()[0]; rec["error_code"] != c.want {
				t.Fatalf("record %v", rec)
			}
			if msg, _ := r.json(t)["error"].(map[string]any)["message"].(string); strings.Contains(msg, "tokens") {
				t.Fatalf("the upstream's free text reached the caller: %q", msg)
			}
			// the runtime's usage plugin reads this wording to keep the upstream's identifiers
			if msg, _ := r.json(t)["error"].(map[string]any)["message"].(string); c.want == "context_length_exceeded" &&
				(!strings.HasPrefix(msg, "upstream rejected the request (status 400") ||
					!strings.HasSuffix(msg, "): it does not fit the model's context window")) {
				t.Fatalf("message %q", msg)
			}
			if len(f.up2.calls()) != 0 {
				t.Fatal("a refusal is the answer: no second deployment is asked")
			}
		})
	}
}
