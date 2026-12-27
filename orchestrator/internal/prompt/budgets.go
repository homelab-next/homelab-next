// SPDX-License-Identifier: Apache-2.0

package prompt

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
)

// The wrap-up rule of ADR-0047 decision 7, as one sentence: with reporting tools, and for a
// profile whose wrap_up_tools is empty, without any. "At most": a run without a gateway token has
// only the controller's backstop, which ends it with no wrap-up.
const (
	wrapUpRule   = "When a tool-call, token or cost budget is spent the run ends, at most after a short wrap-up with only your reporting tools, so record your result before then."
	noWrapUpRule = "When a tool-call, token or cost budget is spent the run ends, at most after a short wrap-up without tools, so record your result before then."
)

// runBudgets is the [run-budgets] block (ADR-0047 decision 7): the budgets the profile sets, by
// their names, as data, and the wrap-up rule. "" for a profile without budgets, so its prompt is
// unchanged. The numbers come from the profile alone, never from a job's text.
func runBudgets(b *profile.Budgets) string {
	if b == nil {
		return ""
	}
	var s strings.Builder
	s.WriteString("[run-budgets] The budgets of this run, set by its profile. They are limits, not targets.\n")
	fmt.Fprintf(&s, "max_input_tokens: %d\nmax_output_tokens: %d\nmax_runtime_s: %d\n", b.MaxInputTokens, b.MaxOutputTokens, b.MaxRuntimeS)
	if b.MaxToolCalls != nil {
		fmt.Fprintf(&s, "max_tool_calls: %d\n", *b.MaxToolCalls)
	}
	if b.MaxCostUSD != nil {
		fmt.Fprintf(&s, "max_cost_usd: %s\n", strconv.FormatFloat(*b.MaxCostUSD, 'f', -1, 64))
	}
	if b.WrapUpCalls != nil {
		fmt.Fprintf(&s, "wrap_up_calls: %d\n", *b.WrapUpCalls)
	}
	rule := wrapUpRule
	if b.WrapUpTools != nil {
		// tool names, held to a run token's pattern when the profile is loaded
		names := strings.Join(b.WrapUpTools, ", ")
		if names == "" {
			names, rule = "none", noWrapUpRule
		}
		fmt.Fprintf(&s, "wrap_up_tools: %s\n", names)
	}
	s.WriteString(rule)
	return s.String()
}
