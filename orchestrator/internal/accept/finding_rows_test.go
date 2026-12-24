// SPDX-License-Identifier: Apache-2.0

package accept

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// TestFindingRowExamples judges the examples that hnx vault mcp's tests read too
// (tests/mcp/test_finding_contract.py): the server refuses before it writes what is rejected here.
func TestFindingRowExamples(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "finding_rows.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			ID          string          `json:"id"`
			Contract    json.RawMessage `json:"contract"`
			FrontMatter json.RawMessage `json:"front_matter"`
			Fails       []string        `json:"fails"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("no example read")
	}
	for _, tc := range doc.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			c, err := Parse(tc.Contract) // JSON is YAML
			if err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			dir := filepath.Join(root, "found")
			if err := os.Mkdir(dir, 0o750); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			note := "---\n" + string(tc.FrontMatter) + "\n---\n\nbody\n"
			if err := os.WriteFile(filepath.Join(dir, "note.md"), []byte(note), 0o600); err != nil {
				t.Fatal(err)
			}
			got := c.Evaluate(Input{TreeRoot: root, Prefix: "found/", Start: start})
			if !slices.Equal(got.Failed, tc.Fails) || len(got.Unchecked) != 0 {
				t.Errorf("failed=%v unchecked=%v, want failed=%v", got.Failed, got.Unchecked, tc.Fails)
			}
		})
	}
}
