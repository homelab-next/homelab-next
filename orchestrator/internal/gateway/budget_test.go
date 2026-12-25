// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

// budgeted gives agent-a a thinking budget and switches it on for the named deployments of chat-a
// (and chat-b's, when named).
func budgeted(budget any, ids ...string) func(map[string]any) {
	return func(cfg map[string]any) {
		cfg["keys"].([]any)[0].(map[string]any)["thinking_budget_tokens"] = budget
		for _, name := range []string{"chat-a", "chat-b", "cloud", "embed"} {
			for _, d := range roleOf(cfg, name)["deployments"].([]any) {
				for _, id := range ids {
					if d.(map[string]any)["id"] == id {
						d.(map[string]any)["thinking_budget"] = true
					}
				}
			}
		}
	}
}

func TestThinkingBudgetIsSetOnTheRequest(t *testing.T) {
	for _, c := range []struct {
		name  string
		extra []any
		want  float64
	}{
		{"added", nil, 4000},
		{"a smaller one stays", []any{"thinking_budget_tokens", 100}, 100},
		{"zero stays", []any{"thinking_budget_tokens", 0}, 0},
		{"a larger one is lowered", []any{"thinking_budget_tokens", 9000}, 4000},
		{"unlimited is lowered", []any{"thinking_budget_tokens", -1}, 4000},
		{"not an integer", []any{"thinking_budget_tokens", "7"}, 4000},
		{"null", []any{"thinking_budget_tokens", nil}, 4000},
		{"the engine's other name, smaller", []any{"reasoning_budget_tokens", 100}, 100},
		{"the engine's other name, larger", []any{"reasoning_budget_tokens", 9000}, 4000},
		{"the other name wins, as in the engine", []any{"reasoning_budget_tokens", 9000, "thinking_budget_tokens", 5}, 4000},
	} {
		for _, stream := range []bool{false, true} {
			name := c.name
			if stream {
				name += ", streaming"
			}
			t.Run(name, func(t *testing.T) {
				f := newFixture(t, budgeted(4000, "chat-a-1", "chat-a-2"))
				extra := append([]any{"stream", stream}, c.extra...)
				if r := f.do(http.MethodPost, "/v1/chat/completions", agentKey, chatBody("chat-a", extra...)); r.status != 200 {
					t.Fatalf("status %d: %s", r.status, r.body)
				}
				sent := append(f.up1.calls(), f.up2.calls()...)[0].body
				if sent["thinking_budget_tokens"] != c.want {
					t.Fatalf("sent %v, want %v", sent["thinking_budget_tokens"], c.want)
				}
				if _, ok := sent["reasoning_budget_tokens"]; ok {
					t.Fatalf("the other name was forwarded: %v", sent)
				}
				if rec := f.records()[0]; rec["thinking_budget_tokens"] != c.want {
					t.Fatalf("recorded %v, want %v: %v", rec["thinking_budget_tokens"], c.want, rec)
				}
			})
		}
	}
}

// Without a budget, or to a deployment without the switch, the body goes out byte for byte as
// it did and the record says nothing.
func TestThinkingBudgetLeavesOtherRequestsAlone(t *testing.T) {
	body := chatBody("chat-a", "thinking_budget_tokens", 9000, "reasoning_budget_tokens", 9000)
	sent := func(edit ...func(map[string]any)) ([]byte, map[string]any) {
		f := newFixture(t, edit...)
		if r := f.do(http.MethodPost, "/v1/chat/completions", agentKey, body); r.status != 200 {
			t.Fatalf("status %d: %s", r.status, r.body)
		}
		return append(f.up1.calls(), f.up2.calls()...)[0].raw, f.records()[0]
	}
	plain, _ := sent()
	for name, edit := range map[string]func(map[string]any){
		"no budget on the key": func(cfg map[string]any) {
			budgeted(nil, "chat-a-1", "chat-a-2")(cfg)
			delete(cfg["keys"].([]any)[0].(map[string]any), "thinking_budget_tokens")
		},
		"no switch on the backend": budgeted(4000),
	} {
		raw, rec := sent(edit)
		if !bytes.Equal(raw, plain) {
			t.Errorf("%s: sent %s, want %s", name, raw, plain)
		}
		if _, ok := rec["thinking_budget_tokens"]; ok {
			t.Errorf("%s: recorded a budget: %v", name, rec)
		}
	}
}

// Each attempt is judged by its own deployment: the failover to one without the switch is sent the
// caller's body, and the record is of the request that answered.
func TestThinkingBudgetFollowsTheDeployment(t *testing.T) {
	f := newFixture(t, budgeted(4000, "chat-a-1"))
	f.up1.set(status(http.StatusInternalServerError))
	f.chat(agentKey, "chat-a")
	first, second := f.up1.calls()[0].body, f.up2.calls()[0].body
	if first["thinking_budget_tokens"] != 4000.0 {
		t.Fatalf("first: %v", first)
	}
	if _, ok := second["thinking_budget_tokens"]; ok {
		t.Fatalf("second: %v", second)
	}
	if _, ok := f.records()[0]["thinking_budget_tokens"]; ok {
		t.Fatalf("record: %v", f.records()[0])
	}
}

func TestThinkingBudgetIsForChatCallsOnly(t *testing.T) {
	f := newFixture(t, budgeted(4000, "embed-1"))
	r := f.do(http.MethodPost, "/v1/embeddings", agentKey, map[string]any{"model": "embed", "input": "x"})
	if r.status != 200 {
		t.Fatalf("status %d: %s", r.status, r.body)
	}
	if sent := f.up3.calls()[0].body; sent["thinking_budget_tokens"] != nil {
		t.Fatalf("sent %v", sent)
	}
}

func TestThinkingBudgetNeverReachesACloudDeployment(t *testing.T) {
	f := newFixture(t, budgeted(4000, "chat-a-1"))
	if r := f.chat(agentKey, "cloud", "X-HNX-TLP", "clear"); r.status != 200 {
		t.Fatalf("status %d: %s", r.status, r.body)
	}
	if sent := f.anth.calls()[0].body; sent["thinking_budget_tokens"] != nil {
		t.Fatalf("sent %v", sent)
	}
	// and the reader refuses a config that would switch it on there
	_, err := ParseConfig(mustJSON(func() map[string]any {
		cfg := baseConfig("http://a", "http://b", "http://c", "http://d")
		budgeted(4000, "cloud-1")(cfg)
		return cfg
	}()))
	if err == nil || !strings.Contains(err.Error(), "thinking_budget is for a local openai deployment only") {
		t.Fatalf("err %v", err)
	}
}

func TestThinkingBudgetRefusals(t *testing.T) {
	for _, c := range []struct {
		name string
		v    any
		want string
	}{
		{"zero", 0, "key agent-a: thinking_budget_tokens: 0 must be a positive integer"},
		{"negative", -5, "key agent-a: thinking_budget_tokens: -5 must be a positive integer"},
		{"null", nil, "thinking_budget_tokens: null is not allowed"},
		{"text", "4000", "not a gateway config"},
		{"the role's context", 8192, "key agent-a: thinking_budget_tokens: 8192 must be below role chat-a's max_context_tokens 8192"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := baseConfig("http://a", "http://b", "http://c", "http://d")
			budgeted(c.v, "chat-a-1")(cfg)
			if _, err := ParseConfig(mustJSON(cfg)); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
		})
	}
	// no role of the key would send it: nothing to hold it below
	cfg := baseConfig("http://a", "http://b", "http://c", "http://d")
	budgeted(1_000_000)(cfg)
	if _, err := ParseConfig(mustJSON(cfg)); err != nil {
		t.Fatal(err)
	}
}
