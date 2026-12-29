// SPDX-License-Identifier: Apache-2.0

//go:build realhelper

package runpack

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/lessons"
	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/prompt"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// realBuilder is a Builder over the real helper, as the Python test set it up.
func realBuilder(t *testing.T) *Builder {
	t.Helper()
	raw := os.Getenv("HNX_RUNPACK_HELPER")
	if raw == "" {
		t.Fatal("HNX_RUNPACK_HELPER is not set: run from tests/agent/test_agent_run_pack.py")
	}
	var helper struct {
		Command []string
		Records string
	}
	if err := json.Unmarshal([]byte(raw), &helper); err != nil {
		t.Fatal(err)
	}
	return &Builder{RecordsDir: helper.Records, RequestDir: t.TempDir(), Limit: 90 * time.Second,
		Launch: Command(helper.Command, helper.Records, os.Environ()), Logf: t.Logf}
}

// The two halves joined: the real `hnx agent run pack` answers the reader's own request and the
// reader takes what it stored. tests/agent/test_agent_run_pack.py makes the helper's files and
// runs this with the build tag realhelper; an ordinary run does not have it.
func TestRunPack_ReadsWhatTheRealHelperWrote(t *testing.T) {
	b := realBuilder(t)
	const task = "Look at <the> finding & mail ops@example.com."
	grants := GrantSet{Toolsets: []string{"lake"}, Servers: []Server{{ID: "lake", Kind: "lake"}}}
	pack, notice := b.Pack(context.Background(), Request{
		RunID: strings.Repeat("a", 32), AgentKey: "reader", Lane: "real", TraceID: strings.Repeat("c", 32),
		Grants: grants, Dispatch: &Dispatch{Text: task, SHA256: Digest(task)},
	})
	if pack == nil {
		t.Fatalf("no pack: %s", notice)
	}
	if !strings.Contains(pack.Prompt, "Look at") || !digestRe.MatchString(pack.ID) ||
		len(pack.Grants.Toolsets) != 1 || len(pack.Grants.Servers) != 1 {
		t.Fatalf("pack = %+v", pack)
	}
}

// The parts a real build cuts are the parts the real helper takes: the lengths fit, each uid
// stands in its part and the digests are accepted.
func TestRunPack_TheRealHelperTakesTheControllersParts(t *testing.T) {
	b := realBuilder(t)
	ix, err := lessons.LoadIndex("../lessons/testdata/lessons", "../lessons/testdata/runbooks")
	if err != nil {
		t.Fatal(err)
	}
	_, meta, err := prompt.Build(context.Background(), prompt.Input{
		Profile: profile.Profile{AgentKey: "reader", PromptContext: profile.PromptContext{RunPack: true, RunPackParts: true}},
		Index:   ix, Task: "The certificate expired and log rotation never ran. Åsa <looks> & reports.",
		Lane: runner.LaneReal, ForPack: true, FullRunbooks: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	pack, notice := b.Pack(context.Background(), Request{
		RunID: strings.Repeat("a", 32), AgentKey: "reader", Lane: "real", TraceID: strings.Repeat("c", 32),
		Grants:   GrantSet{Toolsets: []string{"lake"}, Servers: []Server{{ID: "lake", Kind: "lake"}}},
		Dispatch: DispatchOf(meta.Dispatch, meta.Parts),
	})
	if pack == nil {
		t.Fatalf("no pack: %s", notice)
	}
	for _, p := range meta.Parts {
		if !strings.Contains(pack.Prompt, p.Text) || !strings.Contains(pack.Prompt, " end "+p.Name+" ") {
			t.Errorf("the pack does not hold the part %s", p.Name)
		}
	}
}
