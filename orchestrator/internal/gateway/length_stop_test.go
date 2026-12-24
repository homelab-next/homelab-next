// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"net/http"
	"testing"
)

// A call that stopped at its output limit says so on its usage record: a model that spends the
// whole limit on reasoning answers 200 with no text, and only this word tells it from any other
// answered call.
func TestUsageRecordsAnOutputLimitStop(t *testing.T) {
	delta := func(d, finish string) string {
		return `{"choices":[{"index":0,"delta":` + d + `,"finish_reason":` + finish + `}]}`
	}
	thought := delta(`{"reasoning_content":"hmm"}`, "null")
	cut := delta("{}", `"length"`)
	toolCall := delta(`{"tool_calls":[{"index":0,"id":"c1","function":{"name":"f","arguments":"{"}}]}`, "null")
	for _, c := range []struct {
		name string
		data []string
		want any
	}{
		{"reasoning only", []string{roleChunk, thought, cut, "[DONE]"}, "empty"},
		{"reasoning, then white space", []string{roleChunk, thought, delta(`{"content":"\n\n"}`, "null"), cut, "[DONE]"}, "empty"},
		{"nothing at all", []string{roleChunk, cut, "[DONE]"}, "empty"},
		{"text", []string{roleChunk, textChunk, cut, "[DONE]"}, "partial"},
		{"a cut tool call", []string{roleChunk, thought, toolCall, cut, "[DONE]"}, "partial"},
		{"a whole answer", []string{roleChunk, textChunk, stopChunk, "[DONE]"}, nil},
		{"reasoning only, stopped by the model", []string{roleChunk, thought, stopChunk, "[DONE]"}, nil},
	} {
		t.Run("stream: "+c.name, func(t *testing.T) {
			f := newFixture(t)
			f.up1.set(events(c.data...))
			f.streamChat()
			if rec := f.records()[0]; rec["length_stop"] != c.want || rec["status"] != 200.0 {
				t.Fatalf("length_stop %v, want %v: %v", rec["length_stop"], c.want, rec)
			}
		})
	}
	for _, c := range []struct {
		name    string
		finish  string
		message map[string]any
		want    any
	}{
		{"reasoning only", "length", map[string]any{"content": "", "reasoning_content": "hmm"}, "empty"},
		{"null content", "length", map[string]any{"content": nil}, "empty"},
		{"text", "length", map[string]any{"content": "partial"}, "partial"},
		{"a whole answer", "stop", map[string]any{"content": "hello"}, nil},
	} {
		t.Run("reply: "+c.name, func(t *testing.T) {
			f := newFixture(t)
			f.up1.set(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(mustJSON(map[string]any{"choices": []any{map[string]any{
					"index": 0, "finish_reason": c.finish, "message": c.message}}}))
			})
			r := f.chat(agentKey, "chat-a")
			if rec := f.records()[0]; rec["length_stop"] != c.want || rec["status"] != 200.0 {
				t.Fatalf("length_stop %v, want %v: %d %v", rec["length_stop"], c.want, r.status, rec)
			}
		})
	}
}
