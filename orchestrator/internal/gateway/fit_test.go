// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"
)

// windows declares chat-a's two deployments' context windows (0: none declared).
func windows(a1, a2 int) func(map[string]any) {
	return func(cfg map[string]any) {
		for i, n := range []int{a1, a2} {
			if n != 0 {
				roleOf(cfg, "chat-a")["deployments"].([]any)[i].(map[string]any)["max_context_tokens"] = n
			}
		}
	}
}

func TestARequestIsNotSentToADeploymentItDoesNotFit(t *testing.T) {
	long := []any{map[string]any{"role": "user", "content": strings.Repeat("word ", 600)}} // about 1000 tokens
	for _, c := range []struct {
		name   string
		a1, a2 int
		extra  []any
		want   string // the deployment that serves
	}{
		{"a short request goes to the first", 200, 100000, nil, "chat-a-1"},
		{"a long prompt passes over it", 200, 100000, []any{"messages", long}, "chat-a-2"},
		{"so does a short prompt with a long answer asked for", 200, 100000, []any{"max_tokens", 500}, "chat-a-2"},
		{"and max_completion_tokens", 200, 100000, []any{"max_completion_tokens", 500}, "chat-a-2"},
		{"an undeclared window takes anything", 200, 0, []any{"messages", long}, "chat-a-2"},
		{"nothing declared changes nothing", 0, 0, []any{"messages", long}, "chat-a-1"},
		{"too long for all: the largest window is still asked", 100, 200, []any{"messages", long}, "chat-a-2"},
		{"too long for all, equal windows: in order", 200, 200, []any{"messages", long}, "chat-a-1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, windows(c.a1, c.a2))
			if r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", c.extra...)); r.status != 200 {
				t.Fatalf("%d %s", r.status, r.body)
			}
			if rec := f.records()[0]; rec["deployment"] != c.want || rec["fallbacks"] != 0.0 {
				t.Fatalf("record %v", rec)
			}
		})
	}
}

// The one that fits being down is an outage (502, retryable), never the small one's refusal.
func TestTheTooSmallDeploymentIsNotTheFailoverTarget(t *testing.T) {
	f := newFixture(t, windows(200, 100000), func(cfg map[string]any) { roleOf(cfg, "chat-a")["fallbacks"] = []any{} })
	f.up2.set(status(503))
	r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", "max_tokens", 500))
	if r.status != 502 || len(f.up1.calls()) != 0 {
		t.Fatalf("%d calls %d %s", r.status, len(f.up1.calls()), r.body)
	}
}

// The estimate that passes a deployment over runs high on purpose, so it must not cost a request
// the deployment could have served.
func TestADeploymentPassedOverIsStillTheLastResort(t *testing.T) {
	noFallbacks := func(cfg map[string]any) { roleOf(cfg, "chat-a")["fallbacks"] = []any{} }
	// about 3000 bytes: 1000 tokens at 3 bytes each, 750 at 4
	between := []any{"messages", []any{map[string]any{"role": "user", "content": strings.Repeat("word ", 580)}}}
	f := newFixture(t, windows(900, 100000), noFallbacks)
	f.up2.set(status(503))
	if r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", between...)); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if rec := f.records()[0]; rec["deployment"] != "chat-a-1" || len(f.up2.calls()) != 1 {
		t.Fatalf("record %v", rec)
	}
}

func TestARequestTheLargerDeploymentCannotTakeGoesToTheSmallerOne(t *testing.T) {
	f := newFixture(t, windows(200, 100000), func(cfg map[string]any) {
		roleOf(cfg, "chat-a")["fallbacks"] = []any{}
		d := roleOf(cfg, "chat-a")["deployments"].([]any)[1].(map[string]any)
		d["protocol"] = "anthropic"
	})
	// n > 1 has no Anthropic form
	r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", "n", 2, "max_tokens", 500))
	if r.status != 200 || len(f.up1.calls()) != 1 || len(f.up2.calls()) != 0 {
		t.Fatalf("%d calls %d %d %s", r.status, len(f.up1.calls()), len(f.up2.calls()), r.body)
	}
}

// Nothing else could be sent the request: the largest of the passed-over windows is asked first.
func TestPassedOverDeploymentsAreAskedLargestFirst(t *testing.T) {
	f := newFixture(t, func(cfg map[string]any) {
		roleOf(cfg, "chat-a")["fallbacks"] = []any{}
		ds := roleOf(cfg, "chat-a")["deployments"].([]any)
		third := map[string]any{}
		for k, v := range ds[1].(map[string]any) {
			third[k] = v
		}
		third["id"], third["protocol"], third["max_context_tokens"] = "chat-a-3", "anthropic", 100000
		ds[0].(map[string]any)["max_context_tokens"] = 100
		ds[1].(map[string]any)["max_context_tokens"] = 200
		roleOf(cfg, "chat-a")["deployments"] = append(ds, third)
	})
	r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", "n", 2, "max_tokens", 500))
	if r.status != 200 || len(f.up1.calls()) != 0 || len(f.up2.calls()) != 1 {
		t.Fatalf("%d calls %d %d %s", r.status, len(f.up1.calls()), len(f.up2.calls()), r.body)
	}
}

func TestANegativeContextWindowIsRefused(t *testing.T) {
	cfg := baseConfig("http://a.test", "http://b.test", "http://c.test", "https://d.test")
	windows(-1, 0)(cfg)
	if _, err := ParseConfig(mustJSON(cfg)); err == nil || !strings.Contains(err.Error(), "max_context_tokens") {
		t.Fatalf("%v", err)
	}
}
