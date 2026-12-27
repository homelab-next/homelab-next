// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"hash/maphash"
)

// How many tool calls a reply emitted (ADR-0047 decision 6): every one, parallel calls and every
// choice counted.

// replyToolCalls counts a whole OpenAI reply's choices: each message's tool_calls and a legacy
// function_call. The reply is read where it lies, as replyLengthStop reads it.
func replyToolCalls(choices json.RawMessage) int {
	n := 0
	eachElement(choices, func(choice []byte) {
		vals, _, ok := topLevel(choice, "message")
		if !ok {
			return
		}
		message := last(choice, vals["message"])
		fields, _, ok := topLevel(message, "tool_calls", "function_call")
		if !ok {
			return
		}
		eachElement(last(message, fields["tool_calls"]), func([]byte) { n++ })
		if filled(last(message, fields["function_call"])) {
			n++
		}
	})
	return n
}

// eachElement calls f on each element of a JSON array; anything else has none.
func eachElement(array []byte, f func([]byte)) {
	if len(array) == 0 || array[0] != '[' {
		return
	}
	for i := skipSpace(array, 1); i < len(array) && array[i] != ']'; {
		end := scanValue(array, i)
		f(array[i:end])
		if i = skipSpace(array, end); i < len(array) && array[i] == ',' {
			i = skipSpace(array, i+1)
		}
	}
}

// toolSlot is one tool call of a streamed reply: its choice, and its index there (-1 for a
// legacy function_call).
type toolSlot struct{ choice, index int }

// maxToolSlots bounds what one stream makes the gateway remember: the upstream numbers the calls.
const maxToolSlots = 256

var toolIDSeed = maphash.MakeSeed()

// streamTools counts the tool calls of an OpenAI stream: one per slot, and one more when a slot
// is given another id (an engine that numbers every call 0). Past maxToolSlots a delta of a slot
// that is not remembered counts each time: the count errs upwards and never stops.
type streamTools struct {
	ids map[toolSlot]uint64 // a hash of the slot's id, 0 while it has none
	n   int
}

func (st *streamTools) add(choice int, delta map[string]json.RawMessage) {
	var calls []struct {
		Index int    `json:"index"`
		ID    string `json:"id"`
	}
	_ = json.Unmarshal(delta["tool_calls"], &calls)
	for _, c := range calls {
		st.see(toolSlot{choice, c.Index}, c.ID)
	}
	if filled(delta["function_call"]) {
		st.see(toolSlot{choice, -1}, "")
	}
}

func (st *streamTools) see(slot toolSlot, id string) {
	if st.ids == nil {
		st.ids = map[toolSlot]uint64{}
	}
	var hash uint64
	if id != "" {
		hash = max(maphash.String(toolIDSeed, id), 1)
	}
	had, seen := st.ids[slot]
	switch {
	case !seen:
		st.n++
		if len(st.ids) >= maxToolSlots {
			return
		}
	case hash == 0:
		return
	case had != 0 && hash != had:
		st.n++
	}
	st.ids[slot] = hash
}
