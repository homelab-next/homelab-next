// SPDX-License-Identifier: Apache-2.0

package gateway

import "encoding/json"

// The names of a wrap-up reply's tool calls (ADR-0047 decision 7), read only for a call served
// in wrap-up. How many calls a reply emitted is toolcalls.go's to say.

// maxToolNames bounds the names kept of one reply; past it the reply holds a call without a name,
// which is in no list.
const maxToolNames = 128

// replyToolNames are the names of the tool calls of a whole OpenAI reply's choices ("" for one
// without a name), read where replyToolCalls counts them.
func replyToolNames(choices json.RawMessage) []string {
	var names []string
	add := func(name string) {
		switch {
		case len(names) < maxToolNames:
			names = append(names, name)
		default:
			names[0] = ""
		}
	}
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
		eachElement(last(message, fields["tool_calls"]), func(call []byte) {
			var members map[string]json.RawMessage
			_ = json.Unmarshal(call, &members)
			name := calledName(members["function"])
			if name == "" {
				name = calledName(members["custom"])
			}
			add(name)
		})
		if f := last(message, fields["function_call"]); filled(f) {
			add(calledName(f))
		}
	})
	return names
}

// calledName is the name member of a call's function (or custom) object, by its exact key.
func calledName(raw json.RawMessage) string {
	var members map[string]json.RawMessage
	var name string
	if json.Unmarshal(raw, &members) != nil || json.Unmarshal(members["name"], &name) != nil {
		return ""
	}
	return name
}

// streamNames keeps the names of a stream's tool calls: one per slot (toolSlot), and one more
// when a slot is given another id.
type streamNames struct {
	ids   map[toolSlot]string
	at    map[toolSlot]int // the slot's call in names
	names []string
}

func (sn *streamNames) add(choice int, delta map[string]json.RawMessage) {
	var calls []struct {
		Index    int             `json:"index"`
		ID       string          `json:"id"`
		Function json.RawMessage `json:"function"`
		Custom   json.RawMessage `json:"custom"`
	}
	_ = json.Unmarshal(delta["tool_calls"], &calls)
	for _, c := range calls {
		name := calledName(c.Function)
		if name == "" {
			name = calledName(c.Custom)
		}
		sn.see(toolSlot{choice, c.Index}, c.ID, name)
	}
	if filled(delta["function_call"]) {
		sn.see(toolSlot{choice, -1}, "", calledName(delta["function_call"]))
	}
}

// see takes one piece of the call in slot. A name may come in pieces; an engine that repeats the
// whole name in every piece says it once.
func (sn *streamNames) see(slot toolSlot, id, name string) {
	if sn.ids == nil {
		sn.ids, sn.at = map[toolSlot]string{}, map[toolSlot]int{}
	}
	had, seen := sn.ids[slot]
	switch {
	case !seen, id != "" && had != "" && id != had:
		if len(sn.names) >= maxToolNames {
			sn.names[0] = ""
			return
		}
		sn.at[slot] = len(sn.names)
		sn.names = append(sn.names, name)
	default:
		if i := sn.at[slot]; name != sn.names[i] && len(sn.names[i]) <= maxToolNameBytes {
			sn.names[i] += name
		}
		if id == "" {
			return
		}
	}
	sn.ids[slot] = id
}

// maxToolNameBytes stops a name that keeps growing: it is longer than any name a token lists.
const maxToolNameBytes = 128
