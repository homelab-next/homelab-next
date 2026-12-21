// SPDX-License-Identifier: Apache-2.0

package lessons

import (
	"regexp"
	"strings"
)

// Step is one numbered step of a runbook's "## Steps" section and the check that proves it
// (its "- verify:" line; "" when the step has none).
type Step struct {
	Text   string
	Verify string
}

var (
	stepRe   = regexp.MustCompile(`^\s{0,3}\d{1,3}[.)]\s+(.*\S)\s*$`)
	verifyRe = regexp.MustCompile(`(?i)^\s*[-*]\s+verify:\s*(.*\S)?\s*$`)
)

// parseSteps reads a Steps section: "N. text" starts a step, an indented "- verify: text" line
// gives its check, and any other indented line continues whichever of the two came last. Lines
// before the first step are ignored.
func parseSteps(body string) []Step {
	var out []Step
	inVerify := false
	for _, ln := range strings.Split(body, "\n") {
		if m := stepRe.FindStringSubmatch(ln); m != nil {
			out = append(out, Step{Text: m[1]})
			inVerify = false
			continue
		}
		if len(out) == 0 {
			continue
		}
		cur := &out[len(out)-1]
		if m := verifyRe.FindStringSubmatch(ln); m != nil {
			cur.Verify = strings.TrimSpace(m[1])
			inVerify = true
			continue
		}
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		if inVerify {
			cur.Verify += " " + t
		} else {
			cur.Text += " " + t
		}
	}
	return out
}
