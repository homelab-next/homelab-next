// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"hash/maphash"
)

// The names of a wrap-up reply's tool calls (ADR-0047 decision 7), read only for a call served
// in wrap-up. How many calls a reply emitted is toolcalls.go's to say.

// The bounds on the names kept of one reply: how many calls, and how long a name. Past either
// the names are [""] alone, which is in no wrap-up list, so the reply is a wrap-up violation.
const (
	maxToolNames     = 128
	maxToolNameBytes = 128
)

// nameList is the names of one reply's tool calls, within those bounds.
type nameList struct {
	names []string
	over  bool
}

func (l *nameList) append(name string) {
	if len(l.names) >= maxToolNames || len(name) > maxToolNameBytes {
		l.over = true
	}
	if !l.over {
		l.names = append(l.names, name)
	}
}

func (l *nameList) taken() []string {
	if l.over {
		return []string{""}
	}
	return l.names
}

// replyToolNames are the names of the tool calls of a whole OpenAI reply's choices ("" for one
// without a name), read where replyToolCalls counts them.
func replyToolNames(choices json.RawMessage) []string {
	var names nameList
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
			names.append(name)
		})
		if f := last(message, fields["function_call"]); filled(f) {
			names.append(calledName(f))
		}
	})
	return names.taken()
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
// when a slot is given another id.  It remembers at most maxToolNames slots, each with a hash of
// its id and a bounded name.
type streamNames struct {
	ids map[toolSlot]uint64
	at  map[toolSlot]int // the slot's call in the list
	nameList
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
	if sn.over {
		return
	}
	if sn.ids == nil {
		sn.ids, sn.at = map[toolSlot]uint64{}, map[toolSlot]int{}
	}
	var hash uint64
	if id != "" {
		hash = max(maphash.String(toolIDSeed, id), 1)
	}
	had, seen := sn.ids[slot]
	switch {
	case !seen, hash != 0 && had != 0 && hash != had:
		n := len(sn.names)
		if sn.append(name); sn.over {
			return
		}
		sn.at[slot] = n
	default:
		if i := sn.at[slot]; name != sn.names[i] {
			if len(sn.names[i])+len(name) > maxToolNameBytes {
				sn.over = true
				return
			}
			sn.names[i] += name
		}
		if hash == 0 {
			return
		}
	}
	sn.ids[slot] = hash
}
