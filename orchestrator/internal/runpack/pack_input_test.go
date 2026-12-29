// SPDX-License-Identifier: Apache-2.0

package runpack

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pack.json is handed on only for a provider that claims agent-runner 1.1, only when it has the
// pack's id and its text is the prompt's, and only when both fit what a unit takes; the run has its
// prompt either way.
func TestRunPack_ThePackInput(t *testing.T) {
	big := strings.Repeat("x", 600<<10)
	for name, c := range map[string]struct {
		text, pack string
		with, want bool
		id         string // "" = pack's own
	}{
		"handed on":            {"text", `{"text":"text"}`, true, true, ""},
		"not asked for":        {"text", `{"text":"text"}`, false, false, ""},
		"another text":         {"text", `{"text":"other"}`, true, false, ""},
		"another digest":       {"text", `{"text":"text"}`, true, false, Digest("an earlier pack")},
		"no pack.json":         {"text", "", true, false, ""},
		"too large to be held": {big, `{"text":"` + big + `"}`, true, false, ""},
	} {
		b := helper(t, c.text)
		b.WithPack = c.with
		launch := b.Launch
		b.Launch = func(ctx context.Context, runID, path string) (int, error) {
			status, err := launch(ctx, runID, path)
			if c.pack == "" || err != nil {
				return status, err
			}
			id := c.id
			if id == "" {
				id = Digest(c.pack)
			}
			folder := filepath.Join(b.RecordsDir, runID)
			raw, err := os.ReadFile(filepath.Join(folder, resultFile))
			if err != nil {
				return 0, err
			}
			raw = []byte(strings.Replace(string(raw), Digest("p"), id, 1))
			if err := os.WriteFile(filepath.Join(folder, resultFile), raw, 0o600); err != nil {
				return 0, err
			}
			return status, os.WriteFile(filepath.Join(folder, packFile), []byte(c.pack), 0o600)
		}
		pack, notice := b.Pack(context.Background(), Request{RunID: testRun})
		if pack == nil || pack.Prompt != c.text {
			t.Fatalf("%s: no pack (%q)", name, notice)
		}
		if (pack.Data != nil) != c.want || (c.want && string(pack.Data) != c.pack) {
			t.Errorf("%s: %d bytes of pack input", name, len(pack.Data))
		}
	}
}
