// SPDX-License-Identifier: Apache-2.0

package gateway

// What is read is what is sent: text split over parts, keys without a string value, and logs held
// in a string of JSON.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/promptegress"
)

var (
	splitKeyID = []string{"key AK" + "IAQ7WXM3", "RT5YKP2NBV end"}
	splitAddr  = []string{"host 192.168.", "1.20 end"}
)

func textParts2(split []string) []any {
	return []any{map[string]any{"type": "text", "text": split[0]}, map[string]any{"type": "text", "text": split[1]}}
}

// splitBodies are calls whose text is in pieces, in both dialects.
func splitBodies() map[string]struct {
	path string
	body map[string]any
} {
	type c = struct {
		path string
		body map[string]any
	}
	out := map[string]c{}
	for what, split := range map[string][]string{"key id": splitKeyID, "address": splitAddr} {
		turns := func(role string) []any {
			return []any{map[string]any{"role": role, "content": split[0]}, map[string]any{"role": role, "content": split[1]}}
		}
		chat := func(msgs ...any) c {
			return c{"/v1/chat/completions", map[string]any{"messages": msgs}}
		}
		hi := map[string]any{"role": "user", "content": "hi"}
		out[what+": parts of a message"] = chat(map[string]any{"role": "user", "content": textParts2(split)})
		out[what+": parts of a system message"] = chat(map[string]any{"role": "system", "content": textParts2(split)}, hi)
		out[what+": two user turns"] = chat(turns("user")...)
		out[what+": user turns round a system one"] = chat(turns("user")[0],
			map[string]any{"role": "system", "content": "be brief"}, turns("user")[1])
		out[what+": messages dialect, system blocks"] = c{"/v1/messages", map[string]any{"max_tokens": 5,
			"system": textParts2(split), "messages": []any{hi}}}
		out[what+": messages dialect, two turns"] = c{"/v1/messages", map[string]any{"max_tokens": 5,
			"messages": turns("user")}}
		out[what+": messages dialect, blocks of a turn"] = c{"/v1/messages", map[string]any{"max_tokens": 5,
			"messages": []any{map[string]any{"role": "user", "content": textParts2(split)}}}}
		out[what+": messages dialect, tool result blocks"] = c{"/v1/messages", map[string]any{"max_tokens": 5,
			"messages": []any{map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": textParts2(split)}}}}}}
	}
	return out
}

// sentTexts is every way the text of a sent body can be read: each string alone is in the body
// already, and here each list of parts run together, the turns run together and the system text.
func sentTexts(raw []byte) []string {
	var body struct {
		System   string `json:"system"`
		Messages []struct {
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	_ = json.Unmarshal(raw, &body)
	all := body.System + "\n"
	for _, m := range body.Messages {
		var s string
		var parts []struct{ Text string }
		if json.Unmarshal(m.Content, &s) != nil && json.Unmarshal(m.Content, &parts) == nil {
			for _, p := range parts {
				s += p.Text
			}
		}
		all += s + "\n"
	}
	return []string{string(raw), all}
}

// Whatever reaches a deployment, the rule finds nothing in it that it did not find in the call: run
// over the bytes each upstream was really sent, for both dialects and both protocols.
func TestPromptCheckReadsWhatIsSent(t *testing.T) {
	observe := promptegress.Default()
	observe.Mode = promptegress.ModeObserve
	for name, c := range splitBodies() {
		for _, roleName := range []string{"far", "cloud"} {
			f := newEgress(t, func(o *Options) { o.PromptCheck = observe })
			c.body["model"] = roleName
			r := f.post(c.path, c.body)
			f.waitIdle()
			calls := append(f.far.calls(), f.anth.calls()...)
			if r.status != 200 || len(calls) != 1 {
				continue // this deployment cannot take this body: nothing was sent
			}
			logged := f.logs.String()
			for _, text := range sentTexts(calls[0].raw) {
				v := promptegress.Check(context.Background(), []byte(text), promptegress.Default())
				for class := range v.Classes {
					if !strings.Contains(logged, class+"=") {
						t.Errorf("%s to %s: sent holds %s, which the check did not see: %s", name, roleName, class, text)
					}
				}
			}
		}
	}
}

// Text the Anthropic translation runs together is refused; nothing is sent.
func TestPromptCheckReadsSplitText(t *testing.T) {
	for name, c := range splitBodies() {
		// the Messages route itself puts a blank line between blocks and turns: what is sent is apart
		if c.path == "/v1/messages" && !strings.Contains(name, "two turns") {
			continue
		}
		f := newEgress(t, nil)
		c.body["model"] = "cloud"
		class := "token"
		if strings.HasPrefix(name, "address") {
			class = "private-address"
		}
		t.Run(name, func(t *testing.T) {
			g := f
			g.fixture.t = t
			g.refused(g.post(c.path, c.body), class)
		})
	}
}

func TestPromptCheckReadsEveryKey(t *testing.T) {
	f := newEgress(t, nil)
	addr := strings.Join([]string{"fd12", "3456", "", "10"}, ":")
	for name, value := range map[string]any{"string": "web", "true": true, "false": false, "null": nil,
		"number": 4, "object": map[string]any{}, "list": []any{}} {
		t.Run(name, func(t *testing.T) {
			g := f
			g.fixture.t = t
			g.refused(g.post("/v1/chat/completions", chatBody("far", "x_hosts", map[string]any{addr: value})), "private-address")
			args := string(mustJSON(map[string]any{addr: value}))
			g.refused(g.post("/v1/chat/completions", message(map[string]any{"role": "assistant", "content": nil,
				"tool_calls": []any{map[string]any{"id": "c", "type": "function",
					"function": map[string]any{"name": "run", "arguments": args}}}})), "private-address")
		})
	}
	// a number under a secret's name is a literal too
	f.refused(f.post("/v1/chat/completions", chatBody("far", "password", 90210417)), "secret")
}

func TestPromptCheckCountsLogLinesInsideJSONStrings(t *testing.T) {
	f := newEgress(t, nil)
	log := strings.Repeat("2025-03-01T10:00:00Z host app: started\n", 6)
	args := string(mustJSON(map[string]any{"text": log}))
	f.refused(f.post("/v1/chat/completions", message(map[string]any{"role": "assistant", "content": nil,
		"tool_calls": []any{map[string]any{"id": "c", "type": "function",
			"function": map[string]any{"name": "run", "arguments": args}}}})), "raw-log")
	f.refused(f.post("/v1/messages", map[string]any{"model": "far", "max_tokens": 5, "messages": []any{
		map[string]any{"role": "user", "content": "hi"},
		map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": "t", "name": "a",
			"input": map[string]any{"text": log}}}},
		map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "t", "content": "ok"}}},
	}}), "raw-log")
}

// Ordinary code in a conversation is not a secret.
func TestPromptCheckPassesOrdinaryCode(t *testing.T) {
	f := newEgress(t, nil)
	code := "def login(self, password: str, token: str | None = None):\n    self.password = password\n" +
		"    api_key = os.environ[\"API_KEY\"]\n    token = response.json()[\"access_token\"]\n"
	for _, content := range []any{code, textParts2([]string{code, code})} {
		if r := f.post("/v1/chat/completions", userSays(content)); r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
}
