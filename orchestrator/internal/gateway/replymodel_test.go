// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/trace"
)

// check_reply_model (replymodel.go). chat-a's deployments are configured backend-a1 and
// backend-a2, chat-b's backend-b1. "impostor" is the model a backend must not name.

// checking turns the switch on for every deployment of the roles.
func checking(roles ...string) func(map[string]any) {
	return func(cfg map[string]any) {
		for _, r := range roles {
			for _, d := range roleOf(cfg, r)["deployments"].([]any) {
				d.(map[string]any)["check_reply_model"] = true
			}
		}
	}
}

// completion is a whole chat reply; fields are its model members as written ("" for none).
func completion(fields string) string {
	return `{"id":"c-1","object":"chat.completion",` + fields +
		`"choices":[{"index":0,"message":{"role":"assistant","content":"ANSWER"},"finish_reason":"stop"}],` +
		`"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`
}

func answering(body string) func(http.ResponseWriter, *http.Request, map[string]any) {
	return func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}
}

// naming puts the model members fields at the head of a chunk.
func naming(fields, chunk string) string { return "{" + fields + chunk[1:] }

const (
	other = `"model":"impostor",`
	a1    = `"model":"backend-a1",`
)

func wrongSeries(role, deployment string) string {
	return metricWrong + `{deployment="` + deployment + `",role="` + role + `"}`
}

// refusedByA1 checks a call that chat-a-1 answered as another model and chat-a-2 then served:
// the caller sees today's shape and nothing of the refused reply.
func refusedByA1(t *testing.T, f *fixture, r reply) {
	t.Helper()
	body := string(r.body)
	if r.status != 200 || len(f.up1.calls()) != 1 || len(f.up2.calls()) != 1 || !strings.Contains(body, "two") ||
		!strings.Contains(body, `"chat-a"`) {
		t.Fatalf("%d, %d and %d calls: %s", r.status, len(f.up1.calls()), len(f.up2.calls()), body)
	}
	for _, leak := range []string{"impostor", "backend-a", "ANSWER", "wrong_model"} {
		if strings.Contains(body, leak) {
			t.Fatalf("the reply holds %q: %s", leak, body)
		}
	}
	rec := f.records()[0]
	if rec["deployment"] != "chat-a-2" || rec["status"] != 200.0 || rec["error_code"] != nil ||
		rec["wrong_model_deployment"] != "chat-a-1" || rec["upstream_error"] != nil {
		t.Fatalf("record %v", rec)
	}
	if s := string(mustJSON(rec)); strings.Contains(s, "impostor") || strings.Contains(s, "backend-a") {
		t.Fatalf("the record names a model: %s", s)
	}
	got := f.scrape(adminKey)
	for series, want := range map[string]float64{
		wrongSeries("chat-a", "chat-a-1"): 1, wrongSeries("chat-a", "chat-a-2"): 0,
		att("chat-a", "chat-a-1", attemptFailed): 1, streamSeries(metricEmpty, "chat-a-1"): 0,
		streamSeries(metricBroken, "chat-a-1"): 0, streamSeries(metricResting, "chat-a-1"): 0,
	} {
		if got[series] != want {
			t.Errorf("%s = %v, want %v", series, got[series], want)
		}
	}
}

func TestReplyModelOfAWholeReply(t *testing.T) {
	for _, c := range []struct {
		name, fields string
		same         bool
	}{
		{"the configured model", a1, true},
		{"the configured model, escaped", `"model":"backend\u002da1",`, true},
		{"given twice, both right", a1 + a1, true},
		{"another model", other, false},
		{"none", "", false},
		{"empty", `"model":"",`, false},
		{"null", `"model":null,`, false},
		{"a number", `"model":7,`, false},
		{"an object", `"model":{"id":"backend-a1"},`, false},
		{"another case", `"model":"Backend-A1",`, false},
		{"a trailing space", `"model":"backend-a1 ",`, false},
		{"a provider prefix", `"model":"provider/backend-a1",`, false},
		{"twice, the first wrong", other + a1, false},
		{"twice, the last wrong", a1 + other, false},
		{"twice, the second escaped and wrong", a1 + `"mod\u0065l":"impostor",`, false},
		{"only a case variant of the key", `"Model":"backend-a1",`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, checking("chat-a"))
			f.up1.set(answering(completion(c.fields)))
			f.up2.set(answering(strings.Replace(completion(`"model":"backend-a2",`), "ANSWER", "two", 1)))
			r := f.chat(agentKey, "chat-a")
			if !c.same {
				refusedByA1(t, f, r)
				return
			}
			if r.status != 200 || len(f.up2.calls()) != 0 || !strings.Contains(string(r.body), "ANSWER") {
				t.Fatalf("%d %s", r.status, r.body)
			}
			if rec := f.records()[0]; rec["wrong_model_deployment"] != nil {
				t.Fatalf("record %v", rec)
			}
		})
	}
}

func TestReplyModelOfAStreamBeforeAnythingIsSent(t *testing.T) {
	good := func(chunk string) string { return naming(a1, chunk) }
	bad := func(chunk string) string { return naming(other, chunk) }
	padded := `{"pad":"` + strings.Repeat("p", maxHeldBytes) + `",` + roleChunk[1:]
	for _, c := range []struct {
		name string
		data []string
	}{
		{"the first chunk", []string{bad(roleChunk), good(textChunk), good(stopChunk), "[DONE]"}},
		{"the first chunk carries content", []string{bad(textChunk), good(stopChunk), "[DONE]"}},
		{"no model", []string{textChunk, stopChunk, "[DONE]"}},
		{"an empty model", []string{naming(`"model":"",`, textChunk)}},
		{"a null model", []string{naming(`"model":null,`, textChunk)}},
		{"a number", []string{naming(`"model":1,`, textChunk)}},
		{"twice, the first wrong", []string{naming(other+a1, textChunk), good(stopChunk)}},
		{"twice, the last wrong", []string{naming(a1+other, textChunk), good(stopChunk)}},
		{"a later chunk, still before content", []string{good(roleChunk), bad(roleChunk), good(textChunk), good(stopChunk)}},
		{"a later chunk without one", []string{good(roleChunk), textChunk, good(stopChunk)}},
		{"the usage chunk, before content", []string{good(roleChunk), bad(usageZero), good(stopChunk), "[DONE]"}},
		{"a first chunk large enough to be passed on", []string{bad(padded), good(textChunk), good(stopChunk)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, checking("chat-a"))
			f.up1.set(events(c.data...))
			refusedByA1(t, f, f.streamChat())
		})
	}
}

func TestReplyModelThatMatchesStreams(t *testing.T) {
	f := newFixture(t, checking("chat-a"))
	f.up1.set(events(naming(a1, roleChunk), naming(a1, textChunk), naming(a1, stopChunk), naming(a1, usageZero), "[DONE]"))
	r := f.streamChat()
	data := sseData(r.body)
	if r.status != 200 || len(f.up2.calls()) != 0 || !strings.Contains(string(r.body), "partial") ||
		data[len(data)-1] != "[DONE]" || strings.Contains(string(r.body), "backend-a1") {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if rec := f.records()[0]; rec["wrong_model_deployment"] != nil || rec["output_tokens"] != 0.0 {
		t.Fatalf("record %v", rec)
	}
}

// An error event names no model and keeps its own reason.
func TestReplyModelLeavesAnErrorEventItsReason(t *testing.T) {
	for name, event := range map[string]string{
		"an error field":      ramError,
		"a named error event": "event: error\ndata: " + `{"message":"RAM critical"}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, checking("chat-b"))
			f.up3.set(events(naming(`"model":"backend-b1",`, roleChunk), event))
			r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-b", "stream", true))
			if _, code := r.errCode(t); r.status != 502 || code != "upstream_unavailable" {
				t.Fatalf("%d %s", r.status, r.body)
			}
			rec := f.records()[0]
			why, _ := rec["upstream_error"].(string)
			if rec["wrong_model_deployment"] != nil || !strings.Contains(why, "RAM critical") {
				t.Fatalf("record %v", rec)
			}
			got := f.scrape(adminKey)
			if got[wrongSeries("chat-b", "chat-b-1")] != 0 || got[metricEmpty+`{deployment="chat-b-1",role="chat-b"}`] != 1 {
				t.Fatalf("metrics %v", got)
			}
		})
	}
}

func TestReplyModelAfterContentBreaksTheStream(t *testing.T) {
	for name, later := range map[string]string{
		"another model":   naming(other, strings.Replace(textChunk, "partial", "SPLICED", 1)),
		"no model":        strings.Replace(textChunk, "partial", "SPLICED", 1),
		"the usage chunk": naming(other, usageZero),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, checking("chat-a"))
			f.up1.set(events(naming(a1, textChunk), later, naming(a1, stopChunk), "[DONE]"))
			r := f.streamChat()
			data := sseData(r.body)
			body := string(r.body)
			if r.status != 200 || len(f.up2.calls()) != 0 || len(data) != 2 || !strings.Contains(data[0], "partial") ||
				!strings.Contains(data[1], codeStreamBroken) || strings.Contains(body, "SPLICED") ||
				strings.Contains(body, "impostor") || strings.Contains(body, "backend-a1") {
				t.Fatalf("%d %s", r.status, body)
			}
			rec := f.records()[0]
			why, _ := rec["upstream_error"].(string)
			if rec["status"] != 502.0 || rec["error_code"] != codeStreamBroken || rec["wrong_model_deployment"] != "chat-a-1" ||
				!strings.Contains(why, reasonWrongModel) || strings.Contains(why, "impostor") || strings.Contains(why, "backend-a1") {
				t.Fatalf("record %v", rec)
			}
			got := f.scrape(adminKey)
			if got[wrongSeries("chat-a", "chat-a-1")] != 1 || got[streamSeries(metricBroken, "chat-a-1")] != 1 ||
				got[streamSeries(metricEmpty, "chat-a-1")] != 0 || got[streamSeries(metricResting, "chat-a-1")] != 0 {
				t.Fatalf("metrics %v", got)
			}
		})
	}
}

// A refused deployment does not rest: the next call asks it first again.
func TestReplyModelRestsNoDeployment(t *testing.T) {
	f := newFixture(t, checking("chat-a"))
	f.up1.set(events(naming(other, textChunk), naming(other, stopChunk)))
	for i := 1; i <= 2; i++ {
		if r := f.streamChat(); r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
		f.waitIdle()
		if n := len(f.up1.calls()); n != i {
			t.Fatalf("call %d: the first deployment was asked %d times", i, n)
		}
	}
}

func TestReplyModelWithNothingLeftIsAnErrorThatNamesTheRole(t *testing.T) {
	for _, stream := range []bool{false, true} {
		f := newFixture(t, checking("chat-b"))
		if stream {
			f.up3.set(events(naming(other, textChunk), naming(other, stopChunk), "[DONE]"))
		} else {
			f.up3.set(answering(completion(other)))
		}
		r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-b", "stream", stream))
		typ, code := r.errCode(t)
		body := string(r.body)
		if r.status != 502 || typ != "upstream_error" || code != codeWrongModel || !strings.Contains(body, "chat-b") ||
			strings.Contains(body, "impostor") || strings.Contains(body, "backend-b1") || strings.Contains(body, "ANSWER") ||
			strings.Contains(body, "partial") || r.header.Get("Content-Type") != "application/json" {
			t.Fatalf("stream %v: %d %s", stream, r.status, body)
		}
		rec := f.records()[0]
		if rec["status"] != 502.0 || rec["error_code"] != codeWrongModel || rec["deployment"] != nil ||
			rec["wrong_model_deployment"] != "chat-b-1" || rec["upstream_error"] != nil || rec["cost_usd"] != nil {
			t.Fatalf("record %v", rec)
		}
	}
}

// Two deployments and a fallback: the error is this check's own only when it alone failed them.
func TestReplyModelAcrossDeploymentsAndFallbacks(t *testing.T) {
	wrong := answering(completion(other))
	for _, c := range []struct {
		name          string
		one, two, fb  func(http.ResponseWriter, *http.Request, map[string]any)
		code, refused string
	}{
		{"all three as another model", wrong, wrong, wrong, codeWrongModel, "chat-b-1"},
		{"one down", status(500), wrong, wrong, "upstream_unavailable", "chat-b-1"},
		{"the fallback down", wrong, wrong, status(500), "upstream_unavailable", "chat-a-2"},
		{"credentials refused", status(401), wrong, wrong, "upstream_auth_failed", "chat-b-1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, checking("chat-a", "chat-b"))
			f.up1.set(c.one)
			f.up2.set(c.two)
			f.up3.set(c.fb)
			r := f.chat(agentKey, "chat-a")
			if _, code := r.errCode(t); r.status != 502 || code != c.code || len(f.up3.calls()) != 1 {
				t.Fatalf("%d %s", r.status, r.body)
			}
			if c.code == codeWrongModel && !strings.Contains(string(r.body), "role chat-a ") {
				t.Fatalf("the requested role is not named: %s", r.body)
			}
			if rec := f.records()[0]; rec["wrong_model_deployment"] != c.refused {
				t.Fatalf("record %v", rec)
			}
		})
	}
	// a fallback role serves: today's reply, marked as a fallback's
	f := newFixture(t, checking("chat-a"))
	f.up1.set(wrong)
	f.up2.set(wrong)
	r := f.chat(agentKey, "chat-a")
	if r.status != 200 || r.header.Get(HeaderAttemptedFallbacks) != "1" || r.json(t)["model"] != "chat-a" {
		t.Fatalf("%d %v %s", r.status, r.header, r.body)
	}
	if rec := f.records()[0]; rec["served_role"] != "chat-b" || rec["wrong_model_deployment"] != "chat-a-2" {
		t.Fatalf("record %v", rec)
	}
}

// With the switch off (absent or false) a reply that names another model is relayed as before,
// and with it on a matching reply is the same bytes.
func TestReplyModelSwitchOffChangesNothing(t *testing.T) {
	off := func(cfg map[string]any) {
		roleOf(cfg, "chat-a")["deployments"].([]any)[0].(map[string]any)["check_reply_model"] = false
	}
	whole := completion(other)
	chunks := []string{`{"choices":[{"delta":{"content":"partial"},"index":0}],"model":"impostor"}`,
		`{"choices":[{"delta":{},"finish_reason":"stop","index":0}],"model":"impostor"}`, "[DONE]"}
	var streamed strings.Builder
	for _, c := range chunks {
		streamed.WriteString("data: " + strings.Replace(c, "impostor", "chat-a", 1) + "\n\n")
	}
	matching := func(s string) string { return strings.ReplaceAll(s, "impostor", "backend-a1") }
	for _, c := range []struct {
		name  string
		edit  func(map[string]any)
		named func(string) string
	}{
		{"absent", func(map[string]any) {}, func(s string) string { return s }},
		{"false", off, func(s string) string { return s }},
		{"on, and matching", checking("chat-a"), matching},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, c.edit)
			f.up1.set(answering(c.named(whole)))
			r := f.chat(agentKey, "chat-a")
			if want := strings.Replace(whole, "impostor", "chat-a", 1); r.status != 200 || string(r.body) != want {
				t.Fatalf("%d %s\nwant %s", r.status, r.body, want)
			}
			f.up1.set(events(c.named(chunks[0]), c.named(chunks[1]), chunks[2]))
			if r = f.streamChat(); r.status != 200 || string(r.body) != streamed.String() {
				t.Fatalf("%d %q\nwant %q", r.status, r.body, streamed.String())
			}
			for _, rec := range f.records() {
				if _, ok := rec["wrong_model_deployment"]; ok || rec["deployment"] != "chat-a-1" {
					t.Fatalf("record %v", rec)
				}
			}
		})
	}
}

func TestReplyModelMetricsPage(t *testing.T) {
	page := func(edit ...func(map[string]any)) string {
		f := newFixture(t, edit...)
		return string(f.do("GET", "/metrics", adminKey, nil).body)
	}
	plain, on := page(), page(checking("chat-b"))
	if strings.Contains(plain, "wrong_model") {
		t.Fatalf("the page without the switch: %s", plain)
	}
	var rest, added []string
	for _, line := range strings.SplitAfter(on, "\n") {
		if strings.Contains(line, metricWrong) {
			added = append(added, line)
		} else {
			rest = append(rest, line)
		}
	}
	// HELP, TYPE and the one switched deployment at 0; every other line as it was
	if strings.Join(rest, "") != plain || len(added) != 3 || added[2] != wrongSeries("chat-b", "chat-b-1")+" 0\n" {
		t.Fatalf("added %q\n%s", added, on)
	}
}

// A refused reply is charged what the attempt reserved, not the two tokens it reports.
func TestReplyModelRefusedIsChargedToTheKeyLimit(t *testing.T) {
	for _, stream := range []bool{false, true} {
		f := newFixture(t, checking("chat-b"), func(cfg map[string]any) {
			k := cfg["keys"].([]any)[1].(map[string]any)
			k["limits"] = map[string]any{"window_s": 60, "max_requests": nil, "max_tokens": 200}
		})
		if stream {
			f.up3.set(events(naming(other, textChunk), naming(other, stopChunk), "[DONE]"))
		} else {
			f.up3.set(answering(completion(other)))
		}
		body := chatBody("chat-b", "max_tokens", 50, "stream", stream) // reserves about 75
		for i := range 2 {
			if r := f.do("POST", "/v1/chat/completions", localKey, body); r.status != 502 {
				t.Fatalf("stream %v, call %d: %d %s", stream, i+1, r.status, r.body)
			}
			f.waitIdle()
		}
		if r := f.do("POST", "/v1/chat/completions", localKey, body); r.status != 429 {
			t.Fatalf("stream %v, third: %d %s", stream, r.status, r.body)
		}
	}
}

func TestReplyModelRefusedIsChargedToTheRunBudget(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, c := range []struct {
			budget   int64
			upstream int // calls to up2
			status   int
		}{{150, 0, 403}, {200, 1, 200}} {
			f := newFixture(t, bound(""), noReserve, checking("chat-a", "chat-b"))
			if stream {
				f.up1.set(events(naming(other, textChunk), naming(other, stopChunk), "[DONE]"))
			} else {
				f.up1.set(answering(completion(other)))
				f.up2.set(answering(strings.Replace(completion(`"model":"backend-a2",`),
					`"completion_tokens":1`, `"completion_tokens":90`, 1)))
			}
			if stream {
				f.up2.set(events(naming(`"model":"backend-a2",`, textChunk), naming(`"model":"backend-a2",`, stopChunk),
					naming(`"model":"backend-a2",`, `{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":90}}`), "[DONE]"))
			}
			tok := f.budgeted(runTraceID, "agent-a", outputBudget(c.budget))
			r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", "max_tokens", 100, "stream", stream),
				trace.RunTokenHeader, tok, trace.Header, "00-"+runTraceID+"-"+callerSpan+"-01")
			if r.status != c.status || len(f.up2.calls()) != c.upstream || len(f.up3.calls()) != 0 {
				t.Fatalf("stream %v, budget %d: %d %s, %d and %d later calls", stream, c.budget, r.status, r.body,
					len(f.up2.calls()), len(f.up3.calls()))
			}
			if c.status == 403 {
				exhausted(t, r, "output_tokens")
			}
			// 100 for the refused attempt and 90 for the served one
			exhausted(t, f.ask(tok, "max_tokens", 100), "output_tokens")
		}
	}
}

func TestReplyModelOnTheMessagesRoute(t *testing.T) {
	ask := func(f *fixture, role string, stream bool) reply {
		return f.do("POST", "/v1/messages", agentKey, map[string]any{"model": role, "max_tokens": 16, "stream": stream,
			"messages": []any{map[string]any{"role": "user", "content": "hi"}}})
	}
	for _, stream := range []bool{false, true} {
		wrong := answering(completion(other))
		if stream {
			wrong = events(naming(other, textChunk), naming(other, stopChunk), "[DONE]")
		}
		f := newFixture(t, checking("chat-a", "chat-b"))
		f.up1.set(wrong)
		if !stream {
			f.up2.set(answering(strings.Replace(completion(`"model":"backend-a2",`), "ANSWER", "two", 1)))
		}
		r := ask(f, "chat-a", stream)
		body := string(r.body)
		if r.status != 200 || len(f.up2.calls()) != 1 || !strings.Contains(body, "two") || !strings.Contains(body, `"chat-a"`) ||
			strings.Contains(body, "impostor") || strings.Contains(body, "ANSWER") || strings.Contains(body, "partial") {
			t.Fatalf("stream %v: %d %s", stream, r.status, body)
		}

		f.up3.set(wrong)
		r = ask(f, "chat-b", stream)
		typ, code := anthropicErr(t, r)
		if body = string(r.body); r.status != 502 || typ != "api_error" || code != codeWrongModel ||
			!strings.Contains(body, "role chat-b ") || strings.Contains(body, "impostor") || strings.Contains(body, "backend-b1") {
			t.Fatalf("stream %v: %d %s", stream, r.status, body)
		}
	}
}

// The log line is the one place with both names; what the upstream sent is quoted and cut.
func TestReplyModelLogLine(t *testing.T) {
	var log bytes.Buffer
	f := newFixtureOpts(t, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&log, nil)) }, checking("chat-b"))
	f.up3.set(answering(completion(`"model":"impostor\nforged ` + strings.Repeat("x", 5000) + `TAIL",`)))
	f.chat(agentKey, "chat-b")
	f.waitIdle()
	var line string
	for _, l := range strings.Split(log.String(), "\n") {
		if strings.Contains(l, "reply names another model") {
			line = l
		}
	}
	if !strings.Contains(line, "configured=backend-b1") || !strings.Contains(line, `impostor\\nforged`) ||
		!strings.Contains(line, "deployment=chat-b-1") || strings.Contains(line, "TAIL") || len(line) > 600 {
		t.Fatalf("%d bytes: %s", len(line), line)
	}
}

func TestReplyModelSwitchIsForLocalOpenAIChatOnly(t *testing.T) {
	set := func(role, key string, value any) func(map[string]any) {
		return func(cfg map[string]any) {
			roleOf(cfg, role)["deployments"].([]any)[0].(map[string]any)[key] = value
		}
	}
	for _, c := range []struct {
		name string
		edit []func(map[string]any)
		ok   bool
	}{
		{"local chat", []func(map[string]any){checking("chat-a")}, true},
		{"false on cloud and embedding", []func(map[string]any){set("cloud", "check_reply_model", false),
			set("embed", "check_reply_model", false)}, true},
		{"cloud anthropic", []func(map[string]any){checking("cloud")}, false},
		{"cloud openai", []func(map[string]any){checking("cloud"), set("cloud", "protocol", "openai")}, false},
		{"local anthropic", []func(map[string]any){checking("chat-b"), set("chat-b", "protocol", "anthropic")}, false},
		{"embedding", []func(map[string]any){checking("embed")}, false},
		{"decision", []func(map[string]any){checking("embed"),
			func(cfg map[string]any) { roleOf(cfg, "embed")["kind"] = "decision" }}, false},
	} {
		cfg := baseConfig("http://a.example.com", "http://b.example.com", "http://c.example.com", "http://d.example.com")
		for _, e := range c.edit {
			e(cfg)
		}
		_, err := ParseConfig(mustJSON(cfg))
		if c.ok != (err == nil) || (err != nil && !strings.Contains(err.Error(), "check_reply_model is for a local openai")) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
