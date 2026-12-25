// SPDX-License-Identifier: Apache-2.0

package gateway

import "encoding/json"

// A key may carry a thinking budget (Key.ThinkingBudgetTokens): a reasoning model that has thought
// that many tokens is made to end its reasoning and write the answer. Set above the longest good
// answer of the caller, it cuts only the runaways. llama-server takes it in the request body; it
// prefers reasoning_budget_tokens over thinking_budget_tokens, so both names are read here and only
// the second is sent. Its reply does not say whether the budget ended the reasoning.
const (
	thinkingBudgetField  = "thinking_budget_tokens"
	reasoningBudgetField = "reasoning_budget_tokens"
)

// thinkingBudget is the budget a chat attempt is sent with (only chat asks): nil unless the key has
// one and the deployment's engine reads the field. The caller's own number stands when it is a
// smaller one (0 included); anything else (larger, -1 for unlimited, not an integer) does not.
func (cl *call) thinkingBudget(d *Deployment) *int {
	if !d.ThinkingBudget || d.Locality != "local" ||
		cl.caller.kind != callerKey || cl.caller.key.ThinkingBudgetTokens == nil {
		return nil
	}
	budget := *cl.caller.key.ThinkingBudgetTokens
	for _, f := range []string{reasoningBudgetField, thinkingBudgetField} {
		raw, ok := cl.body[f]
		if !ok || string(raw) == "null" {
			continue
		}
		if v, ok := jsonInt(raw, 0); ok && v < int64(budget) {
			budget = int(v)
		}
		break
	}
	return &budget
}

// withThinkingBudget is body carrying budget under the one name the gateway sends; body itself,
// which the next attempt reads, is not changed.
func withThinkingBudget(body map[string]json.RawMessage, budget int) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(body)+1)
	for k, v := range body {
		out[k] = v
	}
	delete(out, reasoningBudgetField)
	out[thinkingBudgetField] = mustJSON(budget)
	return out
}
