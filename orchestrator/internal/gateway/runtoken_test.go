// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/trace"
)

// Run tokens at the gateway (ADR-0047 decisions 2, 3, 5 and 6, plan step 3), through the real
// HTTP server.

const (
	runKey1    = "run-token-key-one-0123456789abcdef012345"
	runKey2    = "run-token-key-two-0123456789abcdef012345"
	runTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	otherTrace = "0af7651916cd43dd8448eb211c80319c"
	callerSpan = "00f067aa0ba902b7"
	parentHdr  = "00-" + runTraceID + "-" + callerSpan + "-01"
)

func init() {
	testEnv["HNX_SECRET_RUN1"], testEnv["HNX_SECRET_RUN2"] = runKey1, runKey2
}

// bound makes agent-a's calls carry a run token (required) and local-b's optionally, until the
// date.
func bound(from string) func(map[string]any) {
	return func(cfg map[string]any) {
		cfg["run_token_keys"] = map[string]any{"k1": "HNX_SECRET_RUN1", "k2": "HNX_SECRET_RUN2"}
		if from != "" {
			cfg["run_binding_required_from"] = from
		}
		keys := cfg["keys"].([]any)
		keys[0].(map[string]any)["run_binding"] = "required"
		keys[1].(map[string]any)["run_binding"] = "optional"
		keys[1].(map[string]any)["limits"] = nil
	}
}

type mint struct {
	signer, kid, alias, traceID, audience string
	deadline                              time.Duration
}

// token mints a run token at the fixture's clock; zero fields are agent-a's right ones.
func (f *fixture) token(m mint) string {
	f.t.Helper()
	if m.signer == "" {
		m.signer, m.kid = runKey1, "k1"
	}
	if m.audience == "" {
		m.audience = trace.AudienceGateway
	}
	if m.alias == "" && m.audience == trace.AudienceGateway {
		m.alias = "agent-a"
	}
	if m.traceID == "" {
		m.traceID = runTraceID
	}
	if m.deadline == 0 {
		m.deadline = time.Hour
	}
	key, err := trace.NewKey([]byte(m.signer))
	if err != nil {
		f.t.Fatal(err)
	}
	now := f.clock.Now()
	tok, err := trace.MintRunToken(key, trace.Claims{Audience: m.audience, KeyID: m.kid, KeyAlias: m.alias,
		TraceID: m.traceID, RunID: "run-1", Profile: "profile:agent-a",
		Budgets: trace.Budgets{MaxInputTokens: 1_000_000, MaxOutputTokens: 1_000_000, MaxRuntimeS: 600, MaxToolCalls: 50}},
		now, now.Add(m.deadline))
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

func (f *fixture) run(key, model, token string, extra ...string) reply {
	f.t.Helper()
	return f.chat(key, model, append([]string{trace.RunTokenHeader, token, trace.Header, parentHdr}, extra...)...)
}

func wantRefusal(t *testing.T, r reply, status int, code string) {
	t.Helper()
	typ, got := r.errCode(t)
	want := "authentication_error"
	if status == http.StatusForbidden {
		want = "permission_error"
	}
	if r.status != status || got != code || typ != want {
		t.Errorf("got %d %s %s, want %d %s %s", r.status, typ, got, status, want, code)
	}
}

func TestRunTokenRefusals(t *testing.T) {
	f := newFixture(t, bound("2099-01-01"))
	good := f.token(mint{})
	tp := []string{trace.Header, parentHdr}
	with := func(tokens ...string) []string {
		h := tp
		for _, tok := range tokens {
			h = append(h, trace.RunTokenHeader, tok)
		}
		return h
	}
	cases := []struct {
		name    string
		headers []string
		status  int
		code    string
	}{
		{"missing", tp, 401, "run_token_required"},
		{"empty", with(""), 401, "run_token_invalid"},
		{"twice", with(good, good), 401, "run_token_invalid"},
		{"not a token", with("hnxrun1.x.y"), 401, "run_token_invalid"},
		{"forged", with(good[:len(good)-4] + "AAAA"), 401, "run_token_invalid"},
		{"another key's MAC", with(f.token(mint{signer: runKey2, kid: "k1"})), 401, "run_token_invalid"},
		{"unknown kid", with(f.token(mint{signer: runKey1, kid: "k9"})), 401, "run_token_invalid"},
		{"the broker's", with(f.token(mint{audience: trace.AudienceBroker})), 401, "run_token_invalid"},
		{"another alias", with(f.token(mint{alias: "local-b"})), 403, "run_token_mismatch"},
		{"another trace", with(f.token(mint{traceID: otherTrace})), 403, "run_token_mismatch"},
		{"no traceparent", []string{trace.RunTokenHeader, good}, 403, "run_token_mismatch"},
		{"bad traceparent", []string{trace.RunTokenHeader, good, trace.Header, "nonsense"}, 403, "run_token_mismatch"},
		{"two traceparents", append(with(good), trace.Header, parentHdr), 403, "run_token_mismatch"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Helper()
			// the body is not JSON: a gateway that read it first would answer 400
			wantRefusal(t, f.do("POST", "/v1/chat/completions", agentKey, "not json", c.headers...), c.status, c.code)
		})
	}
	for _, path := range []string{"/v1/embeddings", "/v1/systemone", "/v1/messages"} {
		r := f.do("POST", path, agentKey, "not json")
		if r.status != 401 || !strings.Contains(string(r.body), "run_token_required") {
			t.Errorf("%s: %d %s", path, r.status, r.body)
		}
	}
	if n := len(f.up1.calls()) + len(f.up3.calls()) + len(f.anth.calls()); n != 0 {
		t.Errorf("%d upstream calls after refusals", n)
	}
	if recs := f.records(); len(recs) != 0 {
		t.Errorf("records of refusals before the body: %v", recs)
	}
}

// The token is judged before the in-flight cap (R15): a caller without one never learns, or
// takes, a slot.
func TestRunTokenIsJudgedBeforeTheInFlightCap(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	f := newFixtureOpts(t, func(o *Options) { o.MaxInFlightPerKey = 1 }, bound(""))
	var once sync.Once
	f.up1.set(func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		once.Do(func() { close(started) })
		<-release
		openAIBackend("held")(w, r, body)
	})
	done := make(chan reply, 1)
	go func() { done <- f.run(agentKey, "chat-a", f.token(mint{})) }()
	<-started
	wantRefusal(t, f.chat(agentKey, "chat-a"), 401, "run_token_required")
	if r := f.run(agentKey, "chat-a", f.token(mint{})); r.status != 429 {
		t.Errorf("a second call with a token: %d, want 429", r.status)
	}
	close(release)
	if r := <-done; r.status != 200 {
		t.Errorf("held call: %d %s", r.status, r.body)
	}
}

func TestRunTokenAtExpiry(t *testing.T) {
	f := newFixture(t, bound(""))
	tok := f.token(mint{deadline: time.Minute}) // exp is the deadline plus 60 s
	f.clock.Advance(2*time.Minute - time.Nanosecond)
	if r := f.run(agentKey, "chat-a", tok); r.status != 200 {
		t.Errorf("a nanosecond before exp: %d %s", r.status, r.body)
	}
	f.clock.Advance(time.Nanosecond)
	wantRefusal(t, f.run(agentKey, "chat-a", tok), 401, "run_token_invalid")
}

func TestRunTokenKeyRotation(t *testing.T) {
	f := newFixture(t, bound(""))
	one, two := f.token(mint{}), f.token(mint{signer: runKey2, kid: "k2"})
	for _, tok := range []string{one, two} {
		if r := f.run(agentKey, "chat-a", tok); r.status != 200 {
			t.Errorf("during the overlap: %d %s", r.status, r.body)
		}
	}
	// a restart with the old kid gone
	g := newFixture(t, bound(""), func(cfg map[string]any) { delete(cfg["run_token_keys"].(map[string]any), "k1") })
	wantRefusal(t, g.run(agentKey, "chat-a", one), 401, "run_token_invalid")
	if r := g.run(agentKey, "chat-a", two); r.status != 200 {
		t.Errorf("the new kid: %d %s", r.status, r.body)
	}
}

var traceKeys = []string{"trace_id", "span_id", "parent_span_id", "trace_verified", "tool_calls"}

func TestRunTokenVerifiedRecordAndTraceparent(t *testing.T) {
	var logs safeBuffer
	f := newFixtureOpts(t, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&logs, nil)) }, bound(""))
	tok := f.token(mint{})
	if r := f.run(agentKey, "chat-a", tok); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	bad := f.run(agentKey, "chat-a", tok+"x")
	wantRefusal(t, bad, 401, "run_token_invalid")

	rec := f.records()[0]
	span, _ := rec["span_id"].(string)
	if rec["trace_id"] != runTraceID || rec["parent_span_id"] != callerSpan || rec["trace_verified"] != true ||
		rec["tool_calls"] != float64(0) || len(span) != 16 || span == callerSpan {
		t.Errorf("record %v", rec)
	}
	sent := f.up1.calls()[0].header
	if got := sent.Values(trace.Header); len(got) != 1 || got[0] != "00-"+runTraceID+"-"+span+"-01" {
		t.Errorf("traceparent to the local deployment: %q, span %s", got, span)
	}
	if sent.Get(trace.RunTokenHeader) != "" {
		t.Error("the run token reached the upstream")
	}
	log, err := os.ReadFile(f.usage)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "run_token_invalid") {
		t.Error("the refusal is not logged")
	}
	for where, text := range map[string]string{"log": logs.String(), "usage": string(log), "error": string(bad.body)} {
		if strings.Contains(text, tok) || strings.Contains(text, strings.Split(tok, ".")[1]) {
			t.Errorf("the token is in the %s", where)
		}
	}
}

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

var _ io.Writer = (*safeBuffer)(nil)

// Only a deployment in the lab is sent a traceparent, and never the caller's.
func TestTraceparentNeverLeavesTheLab(t *testing.T) {
	f := newFixture(t, bound(""))
	r := f.run(agentKey, "cloud", f.token(mint{}), "X-HNX-TLP", "clear")
	if r.status != 200 || len(f.anth.calls()) != 1 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	for name, v := range f.anth.calls()[0].header {
		if l := strings.ToLower(name); l == trace.Header || strings.Contains(l, "run-token") ||
			strings.Contains(strings.Join(v, ","), runTraceID) {
			t.Errorf("the cloud deployment got %s: %v", name, v)
		}
	}
	if rec := f.records()[0]; rec["trace_id"] != runTraceID || rec["trace_verified"] != true {
		t.Errorf("record %v", rec)
	}
}

func TestOptionalKey(t *testing.T) {
	f := newFixture(t, bound("2026-11-09")) // the clock starts on 2026-11-07
	if r := f.chat(localKey, "chat-b", trace.Header, parentHdr); r.status != 200 {
		t.Fatalf("absent: %d %s", r.status, r.body)
	}
	if r := f.chat(localKey, "chat-b"); r.status != 200 {
		t.Fatalf("absent, no trace: %d %s", r.status, r.body)
	}
	recs := f.records()
	if recs[0]["trace_id"] != runTraceID || recs[0]["trace_verified"] != false || recs[0]["parent_span_id"] != callerSpan {
		t.Errorf("unverified record %v", recs[0])
	}
	for _, k := range traceKeys {
		if _, there := recs[1][k]; !there {
			t.Errorf("a bound key's record without %s: %v", k, recs[1])
		}
	}
	if recs[1]["trace_id"] != nil || recs[1]["span_id"] != nil || recs[1]["trace_verified"] != false {
		t.Errorf("record without a trace %v", recs[1])
	}
	for _, c := range f.up3.calls() {
		if c.header.Get(trace.Header) != "" {
			t.Errorf("an unverified trace was sent on: %q", c.header.Get(trace.Header))
		}
	}
	right := f.token(mint{alias: "local-b"})
	if r := f.run(localKey, "chat-b", right); r.status != 200 {
		t.Fatalf("present: %d %s", r.status, r.body)
	}
	if rec := f.records()[2]; rec["trace_verified"] != true {
		t.Errorf("record %v", rec)
	}
	wantRefusal(t, f.run(localKey, "chat-b", ""), 401, "run_token_invalid")
	wantRefusal(t, f.run(localKey, "chat-b", f.token(mint{})), 403, "run_token_mismatch")
	wantRefusal(t, f.run(localKey, "chat-b", f.token(mint{alias: "local-b", traceID: otherTrace})), 403, "run_token_mismatch")
	f.clock.Advance(36*time.Hour - time.Second) // 2026-11-08T23:59:59Z
	if r := f.chat(localKey, "chat-b"); r.status != 200 {
		t.Errorf("the day before: %d %s", r.status, r.body)
	}
	f.clock.Advance(time.Second)
	wantRefusal(t, f.chat(localKey, "chat-b"), 401, "run_token_required")
}

// A required key is refused without a token whatever the date.
func TestRequiredKeyBeforeTheDate(t *testing.T) {
	f := newFixture(t, bound("2099-01-01"))
	wantRefusal(t, f.chat(agentKey, "chat-a"), 401, "run_token_required")
}

// A key that is not bound, the admin key and the telemetry key are untouched: the header is not
// looked at, no traceparent is sent and the record has none of the trace fields.
func TestUnboundCallersAreAsBefore(t *testing.T) {
	f := newFixture(t, bound("2020-01-01"), func(cfg map[string]any) {
		cfg["keys"].([]any)[0].(map[string]any)["run_binding"] = "none"
	})
	for _, key := range []string{agentKey, adminKey} {
		if r := f.chat(key, "chat-a", trace.RunTokenHeader, "junk", trace.Header, parentHdr); r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
	for _, c := range f.up1.calls() {
		if c.header.Get(trace.Header) != "" || c.header.Get(trace.RunTokenHeader) != "" {
			t.Errorf("sent upstream: %v", c.header)
		}
	}
	for _, rec := range f.records() {
		for _, k := range traceKeys {
			if _, there := rec[k]; there {
				t.Errorf("an unbound call's record has %s: %v", k, rec)
			}
		}
	}
	wantRefusal(t, f.chat(localKey, "chat-b"), 401, "run_token_required")
}

// The listing and usage routes ask for no token.
func TestRoutesWithoutAModelAskForNoToken(t *testing.T) {
	f := newFixture(t, bound("2020-01-01"))
	for key, path := range map[string]string{agentKey: "/v1/models", adminKey: "/v1/usage?start=0&end=1",
		telemetryKey: "/v1/usage?start=0&end=2", localKey: "/v1/models"} {
		if r := f.do("GET", path, key, nil); r.status != 200 {
			t.Errorf("%s: %d %s", path, r.status, r.body)
		}
	}
	if r := f.do("HEAD", "/v1/models", agentKey, nil); r.status != 404 {
		t.Errorf("HEAD: %d", r.status)
	}
	if r := f.chat(telemetryKey, "chat-a"); r.status != 403 {
		t.Errorf("the telemetry key on a model call: %d %s", r.status, r.body)
	}
}

// A token adds a refusal and takes none away: TLP, scope and the prompt check still judge.
func TestRunTokenDoesNotWeakenAdmission(t *testing.T) {
	f := newFixture(t, bound(""))
	tok := f.token(mint{})
	unlabelled := f.run(agentKey, "cloud", tok)
	if _, code := unlabelled.errCode(t); unlabelled.status != 403 || code != "tlp_refused" {
		t.Errorf("unlabelled with a token: %d %s", unlabelled.status, unlabelled.body)
	}
	again := f.run(agentKey, "cloud", tok)
	wantRefusal(t, f.run(agentKey, "cloud", tok+"x"), 401, "run_token_invalid")
	if again.status != 403 || len(f.anth.calls()) != 0 {
		t.Errorf("%d, %d cloud calls", again.status, len(f.anth.calls()))
	}
	// the two refusals are one record: what differs between them (the spans) is left out
	recs := f.records()
	if len(recs) != 1 || recs[0]["count"] != float64(2) || recs[0]["trace_id"] != runTraceID ||
		recs[0]["trace_verified"] != true || recs[0]["span_id"] != nil || recs[0]["parent_span_id"] != callerSpan {
		t.Errorf("records %v", recs)
	}
}

func TestRunTokenOnTheMessagesRoute(t *testing.T) {
	f := newFixture(t, bound(""))
	body := map[string]any{"model": "chat-a", "max_tokens": 10,
		"messages": []any{map[string]any{"role": "user", "content": "Say hello."}}}
	r := f.do("POST", "/v1/messages", agentKey, body, trace.RunTokenHeader, f.token(mint{}), trace.Header, parentHdr)
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if rec := f.records()[0]; rec["trace_verified"] != true {
		t.Errorf("record %v", rec)
	}
}

// tool_calls is what the reply emitted: parallel calls and every choice, streamed and not.
func TestToolCallsAreCounted(t *testing.T) {
	call := func(id string) map[string]any {
		return map[string]any{"id": id, "type": "function", "function": map[string]any{"name": "f", "arguments": "{}"}}
	}
	whole := func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		writeTestJSON(w, 200, map[string]any{"object": "chat.completion", "model": "m", "choices": []any{
			map[string]any{"index": 0, "finish_reason": "tool_calls", "message": map[string]any{"role": "assistant",
				"content": nil, "tool_calls": []any{call("a"), call("b")}}},
			map[string]any{"index": 1, "finish_reason": "tool_calls", "message": map[string]any{"role": "assistant",
				"function_call": map[string]any{"name": "f", "arguments": "{}"}}}}})
	}
	stream := func(deltas ...string) func(http.ResponseWriter, *http.Request, map[string]any) {
		return func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			w.Header().Set("Content-Type", "text/event-stream")
			for _, d := range deltas {
				fmt.Fprintf(w, "data: {\"model\":\"m\",\"choices\":[%s]}\n\n", d)
			}
			fmt.Fprint(w, "data: {\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"},"+
				"{\"index\":1,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n")
		}
	}
	delta := func(choice int, calls string) string {
		return fmt.Sprintf(`{"index":%d,"delta":{"tool_calls":[%s]}}`, choice, calls)
	}
	for _, c := range []struct {
		name    string
		backend func(http.ResponseWriter, *http.Request, map[string]any)
		stream  bool
		want    int
	}{
		{"whole", whole, false, 3},
		{"no call", openAIBackend("hello"), false, 0},
		{"streamed in pieces", stream(delta(0, `{"index":0,"id":"a","function":{"name":"f","arguments":"{"}}`),
			delta(0, `{"index":0,"function":{"arguments":"}"}}`), delta(0, `{"index":1,"id":"b"}`),
			delta(1, `{"index":0,"id":"c"}`)), true, 3},
		{"every call numbered 0", stream(delta(0, `{"index":0,"id":"a"}`), delta(0, `{"index":0,"id":"b"}`),
			delta(0, `{"index":0,"id":"b"}`)), true, 2},
		{"a legacy function call", stream(`{"index":0,"delta":{"function_call":{"name":"f"}}}`,
			`{"index":0,"delta":{"function_call":{"arguments":"{}"}}}`), true, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, bound(""))
			f.up1.set(c.backend)
			r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", "stream", c.stream),
				trace.RunTokenHeader, f.token(mint{}), trace.Header, parentHdr)
			if r.status != 200 {
				t.Fatalf("%d %s", r.status, r.body)
			}
			if rec := f.records()[0]; rec["tool_calls"] != float64(c.want) {
				t.Errorf("tool_calls %v, want %d", rec["tool_calls"], c.want)
			}
		})
	}
}

func TestToolCallsOfAMessagesBackend(t *testing.T) {
	blocks := []any{map[string]any{"type": "text", "text": "ok"},
		map[string]any{"type": "tool_use", "id": "a", "name": "f", "input": map[string]any{}},
		map[string]any{"type": "tool_use", "id": "b", "name": "f", "input": map[string]any{}}}
	whole := func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		writeTestJSON(w, 200, map[string]any{"id": "m1", "type": "message", "role": "assistant", "content": blocks,
			"stop_reason": "tool_use", "usage": map[string]any{"input_tokens": 1, "output_tokens": 1}})
	}
	stream := func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, ev := range []string{`{"type":"message_start","message":{"id":"m1","usage":{"input_tokens":1}}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"text"}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"a","name":"f"}}`,
			`{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"b","name":"f"}}`,
			`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":1}}`,
			`{"type":"message_stop"}`} {
			fmt.Fprintf(w, "data: %s\n\n", ev)
		}
	}
	for name, backend := range map[string]func(http.ResponseWriter, *http.Request, map[string]any){"whole": whole, "stream": stream} {
		f := newFixture(t, bound(""))
		f.anth.set(backend)
		r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("cloud", "stream", name == "stream"),
			trace.RunTokenHeader, f.token(mint{}), trace.Header, parentHdr, "X-HNX-TLP", "clear")
		if r.status != 200 {
			t.Fatalf("%s: %d %s", name, r.status, r.body)
		}
		if rec := f.records()[0]; rec["tool_calls"] != float64(2) {
			t.Errorf("%s: tool_calls %v", name, rec["tool_calls"])
		}
	}
}

func TestRunTokenConfigRefusals(t *testing.T) {
	for _, c := range []struct {
		name, want string
		edit       func(map[string]any)
	}{
		{"binding without keys", "needs run_token_keys", func(c map[string]any) { delete(c, "run_token_keys") }},
		{"no keys in the map", "one key, or two", func(c map[string]any) { c["run_token_keys"] = map[string]any{} }},
		{"three keys", "one key, or two", func(c map[string]any) { c["run_token_keys"].(map[string]any)["k3"] = "HNX_SECRET_RUN3" }},
		{"a kid", "is not a kid", func(c map[string]any) { c["run_token_keys"] = map[string]any{"-k": "HNX_SECRET_RUN1"} }},
		{"a value", "environment", func(c map[string]any) { c["run_token_keys"] = map[string]any{"k1": "a-literal-key"} }},
		{"a caller's env", "already used", func(c map[string]any) { c["run_token_keys"] = map[string]any{"k1": "HNX_SECRET_AGENT"} }},
		{"two kids, one env", "already used", func(c map[string]any) { c["run_token_keys"].(map[string]any)["k2"] = "HNX_SECRET_RUN1" }},
		{"a date", "is not a date", func(c map[string]any) { c["run_binding_required_from"] = "2026-02-30" }},
		{"Go's zero date", "is before 2020-01-01", func(c map[string]any) { c["run_binding_required_from"] = "0001-01-01" }},
		{"an early date", "is before 2020-01-01", func(c map[string]any) { c["run_binding_required_from"] = "2019-12-31" }},
		{"a provider's env", "already used", func(c map[string]any) { c["run_token_keys"] = map[string]any{"k1": "HNX_SECRET_PROVIDER"} }},
		{"a null date", "null is not allowed", func(c map[string]any) { c["run_binding_required_from"] = nil }},
		{"a binding", "is not required, optional or none", func(c map[string]any) {
			c["keys"].([]any)[0].(map[string]any)["run_binding"] = ""
		}},
	} {
		cfg := baseConfig("http://a.test", "http://b.test", "http://c.test", "http://d.test")
		bound("2099-01-01")(cfg)
		c.edit(cfg)
		if _, err := ParseConfig(mustJSON(cfg)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

func TestRunTokenKeyRefusals(t *testing.T) {
	raw := baseConfig("http://a.test", "http://b.test", "http://c.test", "http://d.test")
	bound("")(raw)
	cfg, err := ParseConfig(mustJSON(raw))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"missing": "", "shorter than 32": "short-secret-value", "a caller's key": agentKey, "the other kid's": runKey2,
		"a provider's key": upstreamKey,
	} {
		env := map[string]string{}
		for k, v := range testEnv {
			env[k] = v
		}
		env["HNX_SECRET_RUN1"] = value
		_, err := LoadSecrets(cfg, envLookup(env))
		if err == nil || !strings.Contains(err.Error(), "HNX_SECRET_RUN") {
			t.Errorf("%s: %v", name, err)
		} else if value != "" && strings.Contains(err.Error(), value) {
			t.Errorf("%s: the error holds the value", name)
		}
	}
}

// What differs between two merged refusals is left out, and only two verified ones are verified.
func TestMergedTraceFields(t *testing.T) {
	str := func(s string) *string { return &s }
	a := &TraceFields{TraceID: str(runTraceID), SpanID: str("a1"), ParentSpanID: str(callerSpan), TraceVerified: true}
	other := *a
	other.TraceID = str(otherTrace)
	if m := a.merged(&other); m.TraceID != nil || m.TraceVerified || m.ParentSpanID == nil {
		t.Errorf("differing trace ids: %+v", m)
	}
	other = *a
	other.ParentSpanID = str("b7ad6b7169203331")
	if m := a.merged(&other); m.ParentSpanID != nil || m.TraceID == nil || !m.TraceVerified {
		t.Errorf("differing parent spans: %+v", m)
	}
	other = *a
	other.TraceVerified = false
	if m := a.merged(&other); m.TraceVerified || m.TraceID == nil {
		t.Errorf("one of the two unverified: %+v", m)
	}
}

// Past the distinct records a key may hold, its refusals fold into one record, whatever their
// traces: that record claims none of them.
func TestOverflowRefusalsOfDifferentTraces(t *testing.T) {
	f := newFixture(t, bound(""))
	call := func(tag, traceID, span string) {
		t.Helper()
		r := f.chat(agentKey, "cloud", "X-HNX-Tag", tag, trace.Header, "00-"+traceID+"-"+span+"-01",
			trace.RunTokenHeader, f.token(mint{traceID: traceID}))
		if r.status != http.StatusForbidden {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
	for i := range MaxHeldRefusalsPerKey {
		call(fmt.Sprintf("run-%d", i), runTraceID, callerSpan)
	}
	call("over-a", runTraceID, callerSpan)
	call("over-b", otherTrace, "b7ad6b7169203331")
	for _, rec := range f.records() {
		if rec["aggregated_overflow"] == true {
			if rec["count"] != float64(2) || rec["trace_id"] != nil || rec["trace_verified"] != false ||
				rec["parent_span_id"] != nil {
				t.Errorf("overflow record %v", rec)
			}
			return
		}
	}
	t.Error("no overflow record")
}

// The calls a stream had made are recorded when it breaks off.
func TestToolCallsOfABrokenStream(t *testing.T) {
	f := newFixture(t, bound(""))
	f.up1.set(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"a"},{"index":1,"id":"b"}]}}]}`+"\n\n")
	})
	f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", "stream", true),
		trace.RunTokenHeader, f.token(mint{}), trace.Header, parentHdr)
	recs := f.records()
	if len(recs) != 1 || recs[0]["tool_calls"] != float64(2) || recs[0]["status"] == float64(200) {
		t.Errorf("records %v", recs)
	}
}

// What a stream makes the gateway keep is bounded, and past the bound the count goes on.
func TestStreamToolSlotsAreBounded(t *testing.T) {
	var st streamTools
	for i := range 3 * maxToolSlots {
		st.see(toolSlot{0, i}, strings.Repeat("x", 100))
	}
	if len(st.ids) != maxToolSlots || st.n != 3*maxToolSlots {
		t.Errorf("%d slots, %d calls", len(st.ids), st.n)
	}
	st.see(toolSlot{0, 3*maxToolSlots - 1}, "") // one that is not remembered
	st.see(toolSlot{0, 0}, "")                  // one that is
	if st.n != 3*maxToolSlots+1 {
		t.Errorf("%d calls", st.n)
	}
}

// A call that is not bound is not counted, so nothing of its stream is kept.
func TestUnboundStreamKeepsNoToolSlots(t *testing.T) {
	chunk := `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"a"}]}}]}`
	for _, run := range []*runTrace{nil, {}} {
		st := &openAIStream{cl: &call{run: run}}
		if _, _, ok := st.chunk(chunk); !ok {
			t.Fatal("chunk refused")
		}
		if (st.tools.n == 1) != (run != nil) || (st.tools.ids == nil) != (run == nil) {
			t.Errorf("run %v: %d calls", run, st.tools.n)
		}
	}
}

// One line a second for each key and code, each with its own count; the end of a burst comes out
// with the next refusal or at shutdown.
func TestRunRefusalLog(t *testing.T) {
	var logs safeBuffer
	f := newFixtureOpts(t, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&logs, nil)) }, bound("2020-01-01"))
	lines := func() []string {
		var out []string
		for _, l := range strings.Split(logs.String(), "\n") {
			if i := strings.Index(l, "key="); i >= 0 && strings.Contains(l, "run token") {
				out = append(out, l[i:])
			}
		}
		return out
	}
	for range 100 {
		f.chat(agentKey, "chat-a")
	}
	f.clock.Advance(time.Second)
	f.chat(localKey, "chat-b")
	f.chat(localKey, "chat-b")
	want := []string{
		"key=agent-a code=run_token_required refused=1",
		"key=agent-a code=run_token_required refused=99",
		"key=local-b code=run_token_required refused=1",
	}
	if got := lines(); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	f.server.LogPendingRefusals()
	f.server.LogPendingRefusals()
	want = append(want, "key=local-b code=run_token_required refused=1")
	if got := lines(); !slices.Equal(got, want) {
		t.Errorf("after shutdown got %q, want %q", got, want)
	}
}
