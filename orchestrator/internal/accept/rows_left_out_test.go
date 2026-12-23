// SPDX-License-Identifier: Apache-2.0

package accept

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// A row the vault server filled up with null is judged as strictly as before: the null is no value where a rule
// asks for one, and a key the server never fills in is still a missing field.
func TestRowsLeftOut(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors/rows-left-out.yml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Contract string
		Cases    []struct{ Name, Written, Code, Rule string }
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	c, err := Parse([]byte(doc.Contract))
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, tc := range doc.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "findings", "demo")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "f.md"), []byte("---\nitems:\n"+tc.Written+"---\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			r := c.Evaluate(Input{TreeRoot: root, Prefix: "findings/demo/", Start: time.Now().Add(-time.Minute), Answer: "x"})
			want, detail := StateAccepted, ""
			if tc.Code != "" {
				want = StateRejected
			}
			if tc.Rule != "" {
				detail = "row 0 " + tc.Rule
			}
			if r.State != want || r.Checks[0].Code != tc.Code || r.Checks[0].Detail != detail {
				t.Fatalf("got %+v, want state %s, code %q, detail %q", r, want, tc.Code, detail)
			}
		})
	}
}
