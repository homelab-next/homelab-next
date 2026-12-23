// SPDX-License-Identifier: Apache-2.0

package prompt

import (
	"strings"

	"github.com/homelab-next/homelab-next/orchestrator/internal/lessons"
)

// maxNoticeRunes bounds the notice a run's record carries.
const maxNoticeRunes = 300

// referenceFacts is the [reference-facts] block of a run and the ids it carries, or a notice when
// the facts file is set and cannot be used. A profile with no systems, or with none a fact is
// about, has no block and no notice.
func referenceFacts(in Input) (block string, ids []string, notice string) {
	if in.ReferenceFactsFile == "" || len(in.Systems) == 0 {
		return "", nil, ""
	}
	all, err := lessons.LoadFacts(in.ReferenceFactsFile)
	if err != nil {
		return "", nil, noFacts(in, err.Error())
	}
	block, ids = lessons.RenderFacts(lessons.MatchFacts(all, in.Task, in.Systems), in.Systems, in.MaxFacts, in.MaxFactChars)
	return block, ids, ""
}

// noFacts logs why a run gets no reference facts and returns the notice for its record: one line.
func noFacts(in Input, why string) string {
	r := []rune("no reference facts: " + strings.Join(strings.Fields(why), " "))
	notice := string(r[:min(len(r), maxNoticeRunes)])
	if in.Logf != nil {
		in.Logf("prompt: agent=%s: %s", in.Profile.AgentKey, notice)
	}
	return notice
}
