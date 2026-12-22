// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"reflect"
	"testing"
)

// The request has the shape a Claude Code client sends for a model it does not know, when its
// mid-conversation system messages are on (captured from one against a stand-in server; the texts
// are invented): a top-level system, a user turn of text blocks, then a system turn of text blocks
// with cache_control.
func TestMessagesTakesASystemMessageInTheMiddle(t *testing.T) {
	text := func(s string) map[string]any { return map[string]any{"type": "text", "text": s} }
	cached := map[string]any{"type": "text", "text": "# Environment", "cache_control": map[string]any{"type": "ephemeral"}}
	f := newFixture(t)
	r := f.msgs(agentKey, map[string]any{"model": "chat-a", "max_tokens": 64,
		"system": []any{text("You are an agent.")},
		"messages": []any{
			map[string]any{"role": "user", "content": []any{text("notes"), text("Say hello.")}},
			map[string]any{"role": "system", "content": []any{cached}},
			map[string]any{"role": "assistant", "content": []any{text("Hello.")}},
			map[string]any{"role": "system", "content": "a plain string"},
			map[string]any{"role": "system", "content": []any{}},
			map[string]any{"role": "user", "content": "Again."},
		}})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	var got [][2]any
	for _, m := range f.up1.calls()[0].body["messages"].([]any) {
		msg := m.(map[string]any)
		got = append(got, [2]any{msg["role"], msg["content"]})
	}
	want := [][2]any{{"system", "You are an agent."}, {"user", "notes\n\nSay hello."}, {"system", "# Environment"},
		{"assistant", "Hello."}, {"system", "a plain string"}, {"user", "Again."}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
}

func TestMessagesStillRefusesOtherRolesAndBlocks(t *testing.T) {
	f := newFixture(t)
	for _, m := range []map[string]any{
		{"role": "developer", "content": "x"},
		{"role": "system", "content": []any{map[string]any{"type": "tool_use", "id": "t", "name": "n"}}}} {
		r := f.msgs(agentKey, map[string]any{"model": "chat-a", "max_tokens": 8,
			"messages": []any{map[string]any{"role": "user", "content": "hi"}, m}})
		if r.status != 400 || len(f.up1.calls()) != 0 {
			t.Fatalf("%v: %d %s", m, r.status, r.body)
		}
	}
}

// Only empty system turns leave nothing to send.
func TestMessagesWithNothingButEmptySystemTurnsIsRefused(t *testing.T) {
	f := newFixture(t)
	r := f.msgs(agentKey, map[string]any{"model": "chat-a", "max_tokens": 8,
		"messages": []any{map[string]any{"role": "system", "content": []any{}}}})
	if r.status != 400 || len(f.up1.calls()) != 0 {
		t.Fatalf("%d %s", r.status, r.body)
	}
}
