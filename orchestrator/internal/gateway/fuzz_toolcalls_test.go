// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fuzzseed"
)

// --- FuzzReplyToolCalls ---

// The reply scanner of the run budgets (ADR-0047 decision 6): how many tool calls a whole reply
// emitted, and their names, read where they lie.

// toolCallsRef names the tool calls of a reply as encoding/json reads it.
type toolCallsRef func(data []byte) []string

// memberOf is the value of key in a JSON object, the last of each as a decoder keeps it; nil for
// anything else.
func memberOf(raw json.RawMessage, key string) json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m[key]
}

func elementsOf(raw json.RawMessage) []json.RawMessage {
	var out []json.RawMessage
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

// decodedCalls is the reference: every choice's message's tool_calls and function_call.
func decodedCalls(data []byte) []string {
	return namesOfChoices(elementsOf(memberOf(data, "choices")))
}

// firstChoiceCalls is the wrong reference: the first choice only.
func firstChoiceCalls(data []byte) []string {
	choices := elementsOf(memberOf(data, "choices"))
	return namesOfChoices(choices[:min(len(choices), 1)])
}

func namesOfChoices(choices []json.RawMessage) []string {
	var names []string
	for _, choice := range choices {
		message := memberOf(choice, "message")
		for _, call := range elementsOf(memberOf(message, "tool_calls")) {
			var name string
			if json.Unmarshal(memberOf(memberOf(call, "function"), "name"), &name) != nil || name == "" {
				_ = json.Unmarshal(memberOf(memberOf(call, "custom"), "name"), &name)
			}
			names = append(names, name)
		}
		if f := memberOf(message, "function_call"); filled(f) {
			var name string
			_ = json.Unmarshal(memberOf(f, "name"), &name)
			names = append(names, name)
		}
	}
	return names
}

// replyToolCallsProperty: on a reply that is a JSON object, the scanner counts the calls the
// reference finds, and names them in order; past the bounds on names they are [""], which is in
// no list.
func replyToolCallsProperty(ref toolCallsRef, data []byte) error {
	vals, _, ok := topLevel(data, "choices")
	if !ok {
		return nil
	}
	choices := last(data, vals["choices"])
	want := ref(data)
	if n := replyToolCalls(choices); n != len(want) {
		return fmt.Errorf("replyToolCalls(%q) = %d, the reply holds %d", data, n, len(want))
	}
	long := slices.ContainsFunc(want, func(n string) bool { return len(n) > maxToolNameBytes })
	if len(want) > maxToolNames || long {
		want = []string{""}
	}
	if got := replyToolNames(choices); !slices.Equal(got, want) {
		return fmt.Errorf("replyToolNames(%q) = %q, the reply names %q", data, got, want)
	}
	return nil
}

var replyToolCallsSeeds = [][]any{
	{[]byte(`{"choices":[{"message":{"tool_calls":[{"function":{"name":"a"}},{"type":"custom","custom":{"name":"b"}}]}}]}`)},
	{[]byte(`{"choices":[{"message":{"content":"x"}},{"message":{"function_call":{"name":"c","arguments":"{}"}}}]}`)},
	{[]byte(`{"choices":[{"message":{"tool_calls":[{"function":{"name":"a","name":"b"}}],"tool_calls":[{},1,null]}}]}`)},
	{[]byte(` { "choices" : [ { "message" : { "tool_calls" : [ ] , "function_call" : null } } ] } `)},
	{[]byte(`{"choices":{"message":{}}}`)},
	{[]byte(`[1]`)},
}

func FuzzReplyToolCalls(f *testing.F) {
	for _, s := range replyToolCallsSeeds {
		f.Add(s[0].([]byte))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := replyToolCallsProperty(decodedCalls, data); err != nil {
			t.Fatal(err)
		}
	})
}

func replyToolCallsWith(ref toolCallsRef) func([]any) error {
	return func(a []any) error { return replyToolCallsProperty(ref, a[0].([]byte)) }
}

func TestFuzzReplyToolCallsPropertyCanFail(t *testing.T) {
	fuzzseed.HoldsAndCanFail(t, append(fuzzseed.Corpus(t, "FuzzReplyToolCalls"), replyToolCallsSeeds...),
		replyToolCallsWith(decodedCalls), replyToolCallsWith(firstChoiceCalls))
}
