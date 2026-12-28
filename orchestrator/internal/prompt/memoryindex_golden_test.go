// SPDX-License-Identifier: Apache-2.0

package prompt

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

var fenceToken = regexp.MustCompile(`(<<<?/?facts-data )[0-9a-f]+`)

// TestBuild_AProfileWithoutMemoryIndexIsUnchanged: testdata/prompt_without_memory_index.txt was
// built by the code before the memory index (only the recall's random fence token is replaced).
func TestBuild_AProfileWithoutMemoryIndexIsUnchanged(t *testing.T) {
	state := writeState(t, stateFixture)
	tools := int64(3)
	p := profile.Profile{
		AgentKey: "watcher",
		Budgets:  &profile.Budgets{MaxInputTokens: 100, MaxOutputTokens: 10, MaxRuntimeS: 60, MaxToolCalls: &tools},
		PromptContext: profile.PromptContext{
			StateFile: state, StateLabel: "notes/state.json", KnownIncidentsKey: "collector",
			OwnState: true, Cursor: true, Appendix: []string{"[appendix] all lanes"}, RealAppendix: []string{"[appendix] real"},
		},
	}
	text, _, err := Build(context.Background(), Input{
		Profile: p, Task: "Look at the night's events.", Lane: runner.LaneReal,
		Recall: &Recall{Name: "2026-01-15-practice.md", Part: "Check the hosts.", Drill: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	text = fenceToken.ReplaceAllString(text, "${1}TOKEN")
	path := filepath.Join("testdata", "prompt_without_memory_index.txt")
	if os.Getenv("PRINT_GOLDEN") != "" {
		t.Logf("BEGIN\n%sEND", text)
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if text != string(want) {
		t.Errorf("the prompt changed:\n%s", text)
	}
}
