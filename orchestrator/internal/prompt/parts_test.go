// SPDX-License-Identifier: Apache-2.0

package prompt

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// partsInput is an input with a block for every part: the register block, reference facts, a
// state block, a facts command, a recall, contracts, budgets, the memory purpose and an appendix.
func partsInput(t *testing.T) Input {
	t.Helper()
	facts := writeFile(t, filepath.Join(t.TempDir(), "facts.yml"),
		"schema_version: 1\nfacts:\n  - {id: cert-renewal, audience: agents, systems: [web], text: The certificate is renewed by a timer.}\n", 0o644)
	calls := int64(5)
	return Input{
		Profile: profile.Profile{AgentKey: "watcher", LocalOnly: true,
			Budgets: &profile.Budgets{MaxToolCalls: &calls},
			PromptContext: profile.PromptContext{
				RunPack: true, RunPackParts: true,
				StateFile:         writeState(t, `{"agents": {"watcher": {"seen": "yesterday", "open_incidents": {"disk-1": "disk is filling"}}}}`),
				KnownIncidentsKey: "watcher", OwnState: true, Cursor: true,
				FactsCommand: profile.FactsCommand{Argv: []string{"/bin/echo", "disk 80% full"}},
				MemoryIndex:  &profile.MemoryIndex{},
				Appendix:     []string{"[appendix] Say what you did."},
			}},
		Index: registers(t), Task: matchingTask, Systems: []string{"web"}, Lane: runner.LaneReal,
		Recall:             &Recall{Name: "leak", Part: "look"},
		ReferenceFactsFile: facts, MaxFacts: 4, MaxFactChars: 1000,
		ForPack: true,
	}
}

// Every block of the text is in exactly one part, byte for byte, and the parts come in the
// pack's order.
func TestBuild_EveryBlockIsInExactlyOnePart(t *testing.T) {
	in := partsInput(t)
	whole := in
	whole.Profile.PromptContext.RunPackParts = false
	_, before, err := Build(context.Background(), whole)
	if err != nil {
		t.Fatal(err)
	}
	out, meta, err := Build(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if before.Parts != nil {
		t.Fatalf("parts without the setting: %+v", before.Parts)
	}
	var names, texts []string
	for _, p := range meta.Parts {
		names, texts = append(names, p.Name), append(texts, p.Text)
	}
	if !slices.Equal(names, partNames[:]) {
		t.Fatalf("parts = %v", names)
	}
	if meta.Dispatch != strings.Join(texts, "\n\n") || len(meta.Dispatch) != len(before.Dispatch) {
		t.Fatalf("the dispatch text is not the parts, or has another length: %d and %d", len(meta.Dispatch), len(before.Dispatch))
	}
	// the reference facts' fence token differs between two builds; the own build's text is out
	heads := map[string]string{
		"[dispatch-context]": "dispatch-2-registers", "[reference-facts]": "dispatch-3-facts",
		"[known-incidents]": "dispatch-4-state", "[own-state]": "dispatch-4-state", "[prior-cursor]": "dispatch-4-state",
		"[deterministic-facts]": "dispatch-5-live", "[incident-recall]": "dispatch-5-live",
		"[evidence-appendix]": "dispatch-6-rules", "[run-budgets]": "dispatch-6-rules",
		"[memory-purpose]": "dispatch-6-rules", "[appendix]": "dispatch-6-rules",
	}
	for head, part := range heads {
		if n := strings.Count(out, head); n != 1 {
			t.Errorf("the prompt holds %s %d times", head, n)
		}
		for _, p := range meta.Parts {
			if got, want := strings.Contains(p.Text, head), p.Name == part; got != want {
				t.Errorf("%s in %s: %v", head, p.Name, got)
			}
		}
	}
	rules := meta.Parts[len(meta.Parts)-1].Text
	if strings.Index(rules, "[memory-purpose]") > strings.Index(rules, "[appendix]") {
		t.Error("the memory purpose stands after the lane appendix")
	}
	var uids []string
	for _, it := range meta.Parts[1].Items {
		uids = append(uids, it.UID)
		if it.Digest != in.Index.Digest(it.UID) || it.Digest == "" {
			t.Errorf("item %+v: the digest is not the index's", it)
		}
	}
	if len(uids) == 0 || !slices.Equal(uids, slices.Concat(meta.LessonUIDs, meta.RunbookUIDs)) {
		t.Errorf("items %v, rendered %v %v", uids, meta.LessonUIDs, meta.RunbookUIDs)
	}
}
