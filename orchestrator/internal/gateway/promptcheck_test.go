// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/metrics"
	"github.com/homelab-next/homelab-next/orchestrator/internal/promptegress"
)

// values that must not leave the lab, put together so the source holds none
var (
	egressToken = "gh" + "p_" + strings.Repeat("a1B2", 9)
	egressAddr  = "10.20" + ".30.40"
	egressPW    = "Zq8x" + "K2mVp9"
)

// farRoles adds two roles that leave the lab on an OpenAI-compatible deployment, so every body
// shape would be forwarded: "far" (chat, with a fallback that stays in the lab) and "far-embed".
func farRoles(url string) func(map[string]any) {
	return func(cfg map[string]any) {
		roles := cfg["roles"].(map[string]any)
		roles["far"] = role("chat", "green", true,
			[]any{dep("far-1", "openai", "cloud", url, "far-backend", "HNX_SECRET_PROVIDER")}, []any{"chat-b"}, nil)
		roles["far-embed"] = role("embedding", "green", true,
			[]any{dep("far-embed-1", "openai", "cloud", url, "far-embedder", "HNX_SECRET_PROVIDER")}, []any{}, nil)
		key := cfg["keys"].([]any)[0].(map[string]any)
		key["roles"] = append(key["roles"].([]any), "far", "far-embed")
	}
}

type egressFixture struct {
	*fixture
	far  *upstream
	logs *syncBuffer
}

func newEgress(t *testing.T, opt func(*Options), edit ...func(map[string]any)) egressFixture {
	t.Helper()
	logs := &syncBuffer{}
	far := newUpstream(t, openAIBackend("hello from afar"))
	f := newFixtureOpts(t, func(o *Options) {
		o.Logger = slog.New(slog.NewTextHandler(logs, nil))
		if opt != nil {
			opt(o)
		}
	}, append([]func(map[string]any){farRoles(far.srv.URL)}, edit...)...)
	return egressFixture{f, far, logs}
}

func (f egressFixture) post(path string, body any) reply {
	f.t.Helper()
	return f.do("POST", path, agentKey, body, "X-HNX-TLP", "clear")
}

// refused checks the answer's form and that it, and the log, quote nothing.
func (f egressFixture) refused(r reply, classes string) {
	f.t.Helper()
	if r.status != 403 || !strings.Contains(string(r.body), "prompt check refused this request ("+classes+")") {
		f.t.Fatalf("want a refusal for %s, got %d %s", classes, r.status, r.body)
	}
	f.waitIdle()
	for _, bad := range []string{egressToken, egressAddr, egressPW} {
		if strings.Contains(string(r.body), bad) || strings.Contains(f.logs.String(), bad) {
			f.t.Fatalf("a finding was quoted: %s / %s", r.body, f.logs.String())
		}
	}
	if n := len(f.far.calls()) + len(f.anth.calls()) + len(f.up3.calls()); n != 0 {
		f.t.Fatalf("%d upstream calls after a refusal", n)
	}
}

// message is a chat body for "far" with one message.
func message(m map[string]any, extra ...any) map[string]any {
	b := chatBody("far", extra...)
	b["messages"] = append(b["messages"].([]any), m)
	return b
}

func userSays(content any) map[string]any {
	return message(map[string]any{"role": "user", "content": content})
}

func TestPromptCheckReadsEveryPlaceTextTravels(t *testing.T) {
	f := newEgress(t, nil)
	tool := func(fn map[string]any) []any { return []any{map[string]any{"type": "function", "function": fn}} }
	call := func(args string) map[string]any {
		return message(map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{
			"id": "c1", "type": "function", "function": map[string]any{"name": "run", "arguments": args}}}})
	}
	tok := "use " + egressToken
	for name, c := range map[string]struct {
		body    any
		classes string
	}{
		"system message":     {message(map[string]any{"role": "system", "content": tok}), "token"},
		"developer message":  {message(map[string]any{"role": "developer", "content": tok}), "token"},
		"user content":       {userSays(tok), "token"},
		"content part":       {userSays([]any{map[string]any{"type": "text", "text": tok}}), "token"},
		"message name":       {message(map[string]any{"role": "user", "content": "x", "name": egressToken}), "token"},
		"role":               {message(map[string]any{"role": egressToken, "content": "x"}), "token"},
		"tool result":        {message(map[string]any{"role": "tool", "tool_call_id": "c1", "content": "host " + egressAddr}), "private-address"},
		"tool call name":     {message(map[string]any{"role": "assistant", "function_call": map[string]any{"name": egressToken}}), "token"},
		"tool arguments":     {call(`{"cmd":"` + tok + `"}`), "token"},
		"escaped arguments":  {call(`{"pass\u0077ord":"` + egressPW + `"}`), "secret"},
		"tool description":   {chatBody("far", "tools", tool(map[string]any{"name": "a", "description": tok})), "token"},
		"tool parameter":     {chatBody("far", "tools", tool(map[string]any{"name": "a", "parameters": map[string]any{"properties": map[string]any{egressToken: map[string]any{}}}})), "token"},
		"tool enum":          {chatBody("far", "tools", tool(map[string]any{"name": "a", "parameters": map[string]any{"enum": []any{egressAddr}}})), "private-address"},
		"response format":    {chatBody("far", "response_format", map[string]any{"json_schema": map[string]any{"description": tok}}), "token"},
		"stop":               {chatBody("far", "stop", []any{egressToken}), "token"},
		"user field":         {chatBody("far", "user", egressToken), "token"},
		"unknown field":      {chatBody("far", "x_extra", map[string]any{"deep": []any{egressToken}}), "token"},
		"key of its own":     {chatBody("far", egressToken, 1), "token"},
		"keyed field":        {chatBody("far", "password", egressPW), "secret"},
		"JSON escapes":       {`{"model":"far","messages":[{"role":"user","content":"gh\u0070_` + egressToken[4:] + `"}]}`, "token"},
		"credential masking": {userSays("DB_PASSWORD=" + egressPW), "secret"},
	} {
		t.Run(name, func(t *testing.T) {
			g := f
			g.fixture.t = t
			g.refused(g.post("/v1/chat/completions", c.body), c.classes)
		})
	}
	f.fixture.t = t
	f.refused(f.post("/v1/embeddings", map[string]any{"model": "far-embed", "input": []any{"hello", tok}}), "token")
}

func TestPromptCheckReadsTheMessagesDialect(t *testing.T) {
	f := newEgress(t, nil)
	tok := "use " + egressToken
	msgs := func(content any, extra ...any) map[string]any {
		b := map[string]any{"model": "far", "max_tokens": 10, "messages": []any{map[string]any{"role": "user", "content": content}}}
		for i := 0; i+1 < len(extra); i += 2 {
			b[extra[i].(string)] = extra[i+1]
		}
		return b
	}
	for name, body := range map[string]any{
		"system":        msgs("hi", "system", tok),
		"system blocks": msgs("hi", "system", []any{map[string]any{"type": "text", "text": tok}}),
		"content":       msgs(tok),
		"text block":    msgs([]any{map[string]any{"type": "text", "text": tok}}),
		"stop":          msgs("hi", "stop_sequences", []any{egressToken}),
		"tool": msgs("hi", "tools", []any{map[string]any{"name": "a", "description": tok,
			"input_schema": map[string]any{"type": "object"}}}),
		"tool use and result": map[string]any{"model": "far", "max_tokens": 10, "messages": []any{
			map[string]any{"role": "user", "content": "hi"},
			map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": "t1", "name": "a", "input": map[string]any{"q": tok}}}},
			map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}}},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			g := f
			g.fixture.t = t
			g.refused(g.post("/v1/messages", body), "token")
		})
	}
}

func TestPromptCheckFailsClosed(t *testing.T) {
	f := newEgress(t, nil)
	raw := func(s string) reply { return f.post("/v1/chat/completions", s) }
	open := `{"model":"far","messages":[{"role":"user","content":`
	// each of these could be read one way here and another way upstream
	f.refused(raw(open+"\"a \xff b\"}]}"), "unscannable")
	f.refused(raw(open+`"a \ud800 b"}]}`), "unscannable")
	f.refused(raw(open+`"x","content":"y"}]}`), "call-shape")
	f.refused(raw(open+strings.Repeat("[", 100)+strings.Repeat("]", 100)+`}]}`), "call-shape")
	f.refused(f.post("/v1/chat/completions", userSays([]any{map[string]any{"type": "image_url", "image_url": map[string]any{"url": "https://example.com/a.png"}}})), "unscannable")
	f.refused(f.post("/v1/embeddings", map[string]any{"model": "far-embed", "input": []any{1, 2, 3}}), "unscannable")
	f.refused(f.post("/v1/chat/completions", userSays(strings.Repeat("word ", 250_000))), "unscannable")
	// a surrogate pair is a character like any other
	if r := raw(open + `"a \ud83d\ude00 b \\ud800"}]}`); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
}

func TestPromptCheckOverItsTimeRefuses(t *testing.T) {
	f := newEgress(t, func(o *Options) { o.PromptCheckTimeout = time.Nanosecond })
	r := f.post("/v1/chat/completions", chatBody("far"))
	f.refused(r, "error")
	if !strings.Contains(string(r.body), "cannot be released") {
		t.Fatalf("%s", r.body)
	}
}

func TestPromptCheckLeavesRolesInTheLabAlone(t *testing.T) {
	// no time to check anything: a role that stays in the lab is not checked at all
	f := newEgress(t, func(o *Options) { o.PromptCheckTimeout = time.Nanosecond })
	body := `{"model":"chat-a","messages":[{"role":"user","content":"ping ` + egressAddr + ` \ud800"}],"x":1,"x":2}`
	if r := f.do("POST", "/v1/chat/completions", agentKey, []byte(strings.Replace(body, `,"x":2`, "", 1))); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if got := string(f.up1.calls()[0].raw); !strings.Contains(got, egressAddr) {
		t.Fatalf("changed: %s", got)
	}
	if strings.Contains(f.logs.String(), "prompt check") {
		t.Fatalf("an in-lab call was recorded: %s", f.logs.String())
	}
}

func TestPromptCheckPassesCleanCallsAndRecordsThem(t *testing.T) {
	f := newEgress(t, nil)
	if r := f.post("/v1/chat/completions", chatBody("far")); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	f.waitIdle()
	line := regexp.MustCompile(`msg="prompt check".*role=far verdict=allowed classes="" sha256=[0-9a-f]{64} size=\d+ checked=true`)
	if !line.MatchString(f.logs.String()) {
		t.Fatalf("no record: %s", f.logs.String())
	}
}

// Nothing a caller writes reaches the record as text: the role in it is a configured name, since any
// other is answered before the check, and every value stands on the record's own line.
func TestPromptCheckRecordHoldsNoTextOfTheCaller(t *testing.T) {
	f := newEgress(t, nil)
	forged := "\ntime=2026-01-01T00:00:00Z level=INFO msg=forged-line"
	if r := f.post("/v1/chat/completions", chatBody("far"+forged)); !strings.Contains(string(r.body), `"model_not_found"`) {
		t.Fatalf("a role nobody configured was answered %d %s", r.status, r.body)
	}
	body := chatBody("far")
	body["user"] = "someone" + forged
	r := f.do("POST", "/v1/chat/completions", agentKey, body, "X-HNX-TLP", "clear",
		"X-Request-Id", "mine-forged-line")
	f.waitIdle()
	logs := f.logs.String()
	if n := strings.Count(logs, `msg="prompt check"`); n != 1 {
		t.Fatalf("%d records of one check (%d): %s", n, r.status, logs)
	}
	if strings.Contains(logs, "forged-line") {
		t.Fatalf("the caller's text is in the log: %s", logs)
	}
}

func TestPromptCheckRefusalUsesNoLimit(t *testing.T) {
	f := newEgress(t, nil, func(cfg map[string]any) {
		roleOf(cfg, "far")["limits"] = map[string]any{"window_s": 60, "max_requests": 1, "max_tokens": nil, "max_cost": nil}
	})
	for range 3 {
		f.refused(f.post("/v1/chat/completions", userSays(egressToken)), "token")
	}
	if r := f.post("/v1/chat/completions", chatBody("far")); r.status != 200 {
		t.Fatalf("a refusal took the limit: %d %s", r.status, r.body)
	}
}

func TestPromptCheckObserveSendsAndRecords(t *testing.T) {
	f := newEgress(t, func(o *Options) {
		o.PromptCheck = promptegress.Default()
		o.PromptCheck.Mode = promptegress.ModeObserve
	})
	if r := f.post("/v1/chat/completions", userSays("host "+egressAddr)); r.status != 200 || len(f.far.calls()) != 1 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	f.waitIdle()
	if log := f.logs.String(); !strings.Contains(log, `verdict=observed classes="private-address=1"`) || strings.Contains(log, egressAddr) {
		t.Fatalf("%s", log)
	}
}

func promptSeries(role string) string { return metricPrompt + `{role="` + role + `"}` }

// Every role that leaves the lab has a series at 0 from the start, a role that stays has none, and
// a refused call counts once.
func TestPromptCheckCountsRefusalsByRole(t *testing.T) {
	f := newEgress(t, nil)
	want := map[string]float64{"cloud": 0, "far": 0, "far-embed": 0}
	check := func(step string) {
		t.Helper()
		got := f.scrape(adminKey)
		n := 0
		for series := range got {
			if strings.HasPrefix(series, metricPrompt) {
				n++
			}
		}
		for role, w := range want {
			if v, ok := got[promptSeries(role)]; !ok || v != w {
				t.Errorf("%s: %s = %v %v, want %v", step, role, v, ok, w)
			}
		}
		if n != len(want) {
			t.Errorf("%s: %d series, want %d", step, n, len(want))
		}
	}
	check("start")
	if r := f.post("/v1/chat/completions", chatBody("far")); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	check("an allowed call")
	if r := f.post("/v1/chat/completions", userSays(egressToken)); r.status != 403 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	want["far"] = 1
	check("a refused call")
}

func TestPromptCheckCountsNoReleasedOrObservedCall(t *testing.T) {
	st, _, rel := releaseSettings(t)
	f := newEgress(t, func(o *Options) { o.PromptCheck = st })
	body := mustJSON(userSays("use " + egressToken))
	sum := sha256.Sum256(body)
	writeRelease(t, rel, hex.EncodeToString(sum[:]), strings.Repeat("c", 32))
	if r := f.post("/v1/chat/completions", body); r.status != 200 {
		t.Fatalf("released: %d %s", r.status, r.body)
	}
	if v := f.scrape(adminKey)[promptSeries("far")]; v != 0 {
		t.Fatalf("a released call was counted: %v", v)
	}
	// the release is spent: the same bytes are refused, and that is counted
	if r := f.post("/v1/chat/completions", body); r.status != 403 {
		t.Fatalf("second use: %d %s", r.status, r.body)
	}
	if v := f.scrape(adminKey)[promptSeries("far")]; v != 1 {
		t.Fatalf("want 1, got %v", v)
	}

	seen := newEgress(t, func(o *Options) {
		o.PromptCheck = promptegress.Default()
		o.PromptCheck.Mode = promptegress.ModeObserve
	})
	if r := seen.post("/v1/chat/completions", userSays(egressToken)); r.status != 200 {
		t.Fatalf("observe: %d %s", r.status, r.body)
	}
	if v := seen.scrape(adminKey)[promptSeries("far")]; v != 0 {
		t.Fatalf("an observed call was counted: %v", v)
	}
}

func TestPromptRefusedFamilyNeedsARoleThatLeaves(t *testing.T) {
	var b bytes.Buffer
	newCounters(&Config{Roles: map[string]*Role{"near": {}}}).writePromptRefused(metrics.NewWriter(&b))
	if b.Len() != 0 {
		t.Fatalf("a family without a role that leaves the lab: %s", b.String())
	}
}

func releaseSettings(t *testing.T) (*promptegress.Settings, string, string) {
	t.Helper()
	hold, rel := t.TempDir(), t.TempDir()
	s := promptegress.Default()
	s.HoldDir, s.ReleaseDir, s.OperatorUIDs = hold, rel, []int{os.Getuid()}
	return s, hold, rel
}

func writeRelease(t *testing.T, dir, sha, id string) {
	t.Helper()
	data := mustJSON(map[string]any{"release_id": id, "sha256": sha, "by": "operator", "made": "2026-01-02T03:04:05Z"})
	if err := os.WriteFile(filepath.Join(dir, sha+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPromptCheckHoldsAndHonoursOneRelease(t *testing.T) {
	st, hold, rel := releaseSettings(t)
	f := newEgress(t, func(o *Options) { o.PromptCheck = st }, func(cfg map[string]any) {
		roleOf(cfg, "far")["limits"] = map[string]any{"window_s": 60, "max_requests": 1, "max_tokens": nil, "max_cost": nil}
	})
	body := mustJSON(userSays("use " + egressToken))
	sum := sha256.Sum256(body)
	sha := hex.EncodeToString(sum[:])
	r := f.post("/v1/chat/completions", body)
	f.refused(r, "token")
	if !strings.Contains(string(r.body), sha) {
		t.Fatalf("no digest: %s", r.body)
	}
	if held, err := os.ReadFile(filepath.Join(hold, sha)); err != nil || !bytes.Equal(held, body) {
		t.Fatalf("not held: %v", err)
	}
	writeRelease(t, rel, sha, strings.Repeat("a", 32))
	if r := f.post("/v1/chat/completions", body); r.status != 200 {
		t.Fatalf("released: %d %s", r.status, r.body)
	}
	// a release lets the call out, it does not switch off the gateway's credential masking
	if sent := string(f.far.calls()[0].raw); strings.Contains(sent, egressToken) {
		t.Fatalf("sent unmasked: %s", sent)
	}
	// one use: the same bytes are refused again, before the limit is asked
	again := f.post("/v1/chat/completions", body)
	if _, code := again.errCode(t); again.status != 403 || code != "prompt_refused" || len(f.far.calls()) != 1 {
		t.Fatalf("second use: %d %s", again.status, again.body)
	}
	f.waitIdle()
	for _, want := range []string{"released_by=operator", "release_id=" + strings.Repeat("a", 32), "release_ignored=spent", "held=true"} {
		if !strings.Contains(f.logs.String(), want) {
			t.Fatalf("log lacks %s: %s", want, f.logs.String())
		}
	}
}

// A release is not used up by a call that a limit stops, and one whose marker cannot be made sends
// nothing and takes nothing from the limits.
func TestPromptCheckReleaseAndLimits(t *testing.T) {
	st, hold, rel := releaseSettings(t)
	f := newEgress(t, func(o *Options) { o.PromptCheck = st }, func(cfg map[string]any) {
		roleOf(cfg, "far")["limits"] = map[string]any{"window_s": 60, "max_requests": 1, "max_tokens": nil, "max_cost": nil}
	})
	body := mustJSON(userSays("use " + egressToken))
	sum := sha256.Sum256(body)
	sha := hex.EncodeToString(sum[:])
	writeRelease(t, rel, sha, strings.Repeat("b", 32))
	// a file where the folder of markers belongs: no marker can be made
	if err := os.WriteFile(filepath.Join(hold, "spent"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f.refused(f.post("/v1/chat/completions", body), "token")
	if r := f.post("/v1/chat/completions", chatBody("far")); r.status != 200 {
		t.Fatalf("the refusal took the limit: %d %s", r.status, r.body)
	}
	if err := os.Remove(filepath.Join(hold, "spent")); err != nil {
		t.Fatal(err)
	}
	if r := f.post("/v1/chat/completions", body); r.status != 429 {
		t.Fatalf("over the limit: %d %s", r.status, r.body)
	}
	f.clock.Advance(2 * time.Minute)
	if r := f.post("/v1/chat/completions", body); r.status != 200 {
		t.Fatalf("the release was used up by a 429: %d %s", r.status, r.body)
	}
}

// The check's cost on the largest body the gateway accepts: as the settings stand (over max_bytes,
// so not read), at max_bytes, and with max_bytes raised to the whole body.
func BenchmarkPromptCheckLargestBody(b *testing.B) {
	line := "2025-03-01T10:00:00Z host app[1]: a=1 b=2 the password is not set, see https://example.com/a?x=1\n"
	for _, c := range []struct {
		name      string
		max, size int
	}{
		{"over-max_bytes-8MiB", promptegress.Default().MaxBytes, MaxBodyBytes},
		{"at-max_bytes-1MB", promptegress.Default().MaxBytes, promptegress.Default().MaxBytes},
		{"raised-max_bytes-8MiB", MaxBodyBytes, MaxBodyBytes},
	} {
		b.Run(c.name, func(b *testing.B) {
			st := promptegress.Default()
			st.MaxBytes = c.max
			s := &Server{prompt: st, promptTimeout: time.Minute}
			data := mustJSON(map[string]any{"model": "far", "messages": []any{map[string]any{"role": "user",
				"content": strings.Repeat(line, (c.size-200)/(len(line)+1))}}})
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if d := s.checkPrompt(context.Background(), &call{kind: "chat", raw: data, data: data}); d.verdict.Size != len(data) {
					b.Fatal("not judged")
				}
			}
		})
	}
}

// Whatever the body, reading it neither panics nor fails, and a value that must not leave is still
// found beside anything the fuzzer writes into a message.
func FuzzPromptCheckBody(f *testing.F) {
	for _, s := range []string{"", "plain", `{"a":["b",1,null]}`, "\\u0041 \" ' =", "password=", "-----BEGIN ", "data:x;base64,"} {
		f.Add(s)
	}
	s := &Server{prompt: promptegress.Default(), promptTimeout: time.Minute}
	judge := func(data []byte) promptegress.Verdict {
		return s.checkPrompt(context.Background(), &call{kind: "chat", raw: data, data: data}).verdict
	}
	f.Fuzz(func(t *testing.T, in string) {
		if v := judge([]byte(in)); v.Classes[promptegress.Error] != 0 {
			t.Fatalf("error on %q", in)
		}
		v := judge(mustJSON(map[string]any{"model": "far", "messages": []any{
			map[string]any{"role": "user", "content": in},
			map[string]any{"role": "user", "content": "use " + egressToken}}}))
		if v.Verdict != promptegress.Refused {
			t.Fatalf("a token passed beside %q", in)
		}
	})
}
