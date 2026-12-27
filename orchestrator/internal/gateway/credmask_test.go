// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/promptegress"
)

// fakeAWSID is built from pieces so no credential-shaped literal sits in the repository.
const fakeAWSID = "AKIA" + "FAKEFAKEFAKE0000"

// Every route a model call can take masks the body before any deployment is sent it, and the log
// holds the count only.
func TestGatewayMasksCredentialsOnEveryRoute(t *testing.T) {
	var logs syncBuffer
	f := newFixtureOpts(t, func(o *Options) {
		o.Logger = slog.New(slog.NewTextHandler(&logs, nil))
		// the prompt check would refuse the cloud calls; observing, they are sent, masked
		o.PromptCheck = promptegress.Default()
		o.PromptCheck.Mode = promptegress.ModeObserve
	})
	secret := "hunter2-fake-pw"
	leaky := "env: DB_PASSWORD=" + secret + " id " + fakeAWSID + " url https://alice:" + secret + "@git.example.test/r"
	clean := func(raw []byte) {
		t.Helper()
		for _, bad := range []string{secret, fakeAWSID} {
			if strings.Contains(string(raw), bad) {
				t.Fatalf("the deployment was sent a credential: %s", raw)
			}
		}
		if !strings.Contains(string(raw), "[redacted credential]") {
			t.Fatalf("nothing was masked: %s", raw)
		}
	}
	messages := []any{
		map[string]any{"role": "system", "content": "tools said " + leaky},
		map[string]any{"role": "user", "content": "plain question"},
		map[string]any{"role": "tool", "content": `{"api_key": "` + secret + `"}`},
	}
	// the Anthropic deployment takes no tool role
	cloudMessages := []any{messages[0], messages[1],
		map[string]any{"role": "user", "content": `{"api_key": "` + secret + `"}`}}

	// chat to a local deployment
	if r := f.do("POST", "/v1/chat/completions", agentKey,
		map[string]any{"model": "chat-a", "messages": messages, "api_key": secret}, "X-HNX-TLP", "clear"); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	clean(f.up1.calls()[0].raw)
	if got := f.up1.calls()[0].body["messages"].([]any)[1].(map[string]any)["content"]; got != "plain question" {
		t.Fatalf("an innocent message changed: %v", got)
	}

	// chat to the Anthropic deployment (translated)
	if r := f.do("POST", "/v1/chat/completions", agentKey,
		map[string]any{"model": "cloud", "messages": cloudMessages}, "X-HNX-TLP", "clear"); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	clean(f.anth.calls()[0].raw)

	// the Messages route, with a tool result block
	r := f.msgs(agentKey, map[string]any{"model": "chat-a", "max_tokens": 50,
		"system": "key " + fakeAWSID,
		"messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "text", "text": "pw " + leaky}}}}}, "X-HNX-TLP", "clear")
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	clean(f.up1.calls()[1].raw)

	// embeddings
	if r := f.do("POST", "/v1/embeddings", agentKey,
		map[string]any{"model": "embed", "input": []any{leaky}}, "X-HNX-TLP", "clear"); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	clean(f.up3.calls()[0].raw)

	f.waitIdle()
	text := logs.String()
	if !strings.Contains(text, "credentials masked") || !strings.Contains(text, "masked=") {
		t.Fatalf("no count logged: %s", text)
	}
	if strings.Contains(text, secret) || strings.Contains(text, fakeAWSID) {
		t.Fatalf("the log holds a value: %s", text)
	}
}

func TestGatewayLeavesAnInnocentBodyAsItCame(t *testing.T) {
	var logs syncBuffer
	f := newFixtureOpts(t, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	body := map[string]any{"model": "chat-a", "max_tokens": 20, "messages": []any{
		map[string]any{"role": "user", "content": "The token budget: sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 and 123e4567-e89b-12d3-a456-426614174000"}}}
	if r := f.do("POST", "/v1/chat/completions", agentKey, body, "X-HNX-TLP", "clear"); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	got := f.up1.calls()[0].body
	if got["messages"].([]any)[0].(map[string]any)["content"] != body["messages"].([]any)[0].(map[string]any)["content"] || got["max_tokens"] != 20.0 {
		t.Fatalf("changed: %s", f.up1.calls()[0].raw)
	}
	f.waitIdle()
	if strings.Contains(logs.String(), "credentials masked") {
		t.Fatalf("logged a mask for nothing: %s", logs.String())
	}
}

// syncBuffer is a log sink the handler goroutines and the test share.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// The usage record carries how many values were masked and never a value (PRJ-083 step 2).
func TestMaskedCountInUsageRecord(t *testing.T) {
	secret := "hunter2-fake-pw"
	usageJSON := func(f *fixture) []byte {
		f.t.Helper()
		f.waitIdle()
		r := f.do("GET", "/v1/usage?start=0&end=4102444800", adminKey, nil)
		if r.status != 200 {
			f.t.Fatalf("usage: %d %s", r.status, r.body)
		}
		return r.body
	}
	send := func(f *fixture, content string) {
		f.t.Helper()
		body := map[string]any{"model": "chat-a", "messages": []any{map[string]any{"role": "user", "content": content}}}
		if r := f.do("POST", "/v1/chat/completions", agentKey, body, "X-HNX-TLP", "clear"); r.status != 200 {
			f.t.Fatalf("%d %s", r.status, r.body)
		}
	}
	count := func(f *fixture) float64 {
		f.t.Helper()
		recs := f.records()
		if len(recs) != 1 {
			f.t.Fatalf("want one record, got %v", recs)
		}
		n, ok := recs[0]["masked_credentials"].(float64)
		if !ok {
			f.t.Fatalf("masked_credentials missing or not a number: %v", recs[0])
		}
		return n
	}

	t.Run("no credentials counts zero", func(t *testing.T) {
		f := newFixture(t)
		send(f, "plain question")
		if n := count(f); n != 0 {
			t.Fatalf("masked_credentials = %v, want 0", n)
		}
	})
	t.Run("two credentials count two", func(t *testing.T) {
		f := newFixture(t)
		send(f, `{"api_key": "`+secret+`"} id `+fakeAWSID)
		if n := count(f); n != 2 {
			t.Fatalf("masked_credentials = %v, want 2", n)
		}
	})
	t.Run("the record never holds the value", func(t *testing.T) {
		f := newFixture(t)
		send(f, `{"api_key": "`+secret+`"} id `+fakeAWSID)
		j := usageJSON(f)
		for _, raw := range []string{secret, fakeAWSID} {
			if bytes.Contains(j, []byte(raw)) {
				t.Fatalf("the usage record holds a credential value: %s", j)
			}
		}
		if !bytes.Contains(j, []byte(`"masked_credentials":2`)) {
			t.Fatalf("count absent from the record JSON: %s", j)
		}
	})
	t.Run("a refused call still counts and never holds the value", func(t *testing.T) {
		f := newFixture(t)
		// the cloud role without a TLP header is refused at admission, after the body was masked
		body := map[string]any{"model": "cloud", "messages": []any{map[string]any{"role": "user",
			"content": `{"api_key": "` + secret + `"} id ` + fakeAWSID}}}
		if r := f.do("POST", "/v1/chat/completions", agentKey, body); r.status == 200 {
			t.Fatalf("expected a refusal: %s", r.body)
		}
		if n := count(f); n != 2 {
			t.Fatalf("masked_credentials = %v, want 2", n)
		}
		j := usageJSON(f)
		for _, raw := range []string{secret, fakeAWSID} {
			if bytes.Contains(j, []byte(raw)) {
				t.Fatalf("the usage record holds a credential value: %s", j)
			}
		}
	})
}
