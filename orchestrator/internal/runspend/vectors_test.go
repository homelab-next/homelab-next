// SPDX-License-Identifier: Apache-2.0

package runspend

import (
	"encoding/json"
	"os"
	"testing"
)

// The vectors homelabnext/agent_ops reads too: the invariant allows what the controller allows.
func TestSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../conformance/fixtures/runspend_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			Name    string   `json:"name"`
			Records []Record `json:"records"`
			Budgets struct {
				In    int64    `json:"max_input_tokens"`
				Out   int64    `json:"max_output_tokens"`
				Cost  *float64 `json:"max_cost_usd"`
				Calls *int64   `json:"max_tool_calls"`
				Wrap  *int64   `json:"wrap_up_calls"`
			} `json:"budgets"`
			Over string `json:"over"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Cases) == 0 {
		t.Fatalf("no vectors: %v", err)
	}
	for _, c := range doc.Cases {
		b := c.Budgets
		got := Sum(c.Records, "t", "run-1", "agent-x").Over(Budgets{
			InputTokens: b.In, OutputTokens: b.Out, CostUSD: b.Cost, ToolCalls: b.Calls, WrapUpCalls: b.Wrap,
		})
		if got != c.Over {
			t.Errorf("%s: over %q, want %q", c.Name, got, c.Over)
		}
	}
}
