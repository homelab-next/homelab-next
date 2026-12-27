// SPDX-License-Identifier: Apache-2.0

package promptegress

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// promptVectors is the repository's own conformance/fixtures/prompt_egress_vectors.json, which
// tools/prompt_egress_vectors.py writes and the Python reference passes (ADR-0061 decision 6). It
// is read in place, never copied.
const promptVectors = "../../../conformance/fixtures/prompt_egress_vectors.json"

// Every vector of the file is judged here: a field this test does not read, or a setting the
// gateway does not know, fails rather than being passed over.
func TestEverySharedVector(t *testing.T) {
	data, err := os.ReadFile(promptVectors)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		GeneratedBy string `json:"generated_by"`
		RuleVersion string `json:"rule_version"`
		Vectors     []struct {
			Name     string          `json:"name"`
			Class    string          `json:"class"`
			Parts    []string        `json:"parts"`
			Hex      *string         `json:"hex"`
			Settings json.RawMessage `json:"settings"`
			Verdict  string          `json:"verdict"`
			Classes  []string        `json:"classes"`
		} `json:"vectors"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		t.Fatal(err)
	}
	if file.RuleVersion != RuleVersion {
		t.Fatalf("the vectors are of rule version %s, this is %s", file.RuleVersion, RuleVersion)
	}
	if len(file.Vectors) < 59 {
		t.Fatalf("only %d vectors", len(file.Vectors))
	}
	for _, v := range file.Vectors {
		s := Default()
		if v.Settings != nil {
			if s, err = Parse(v.Settings); err != nil {
				t.Errorf("%s: settings: %v", v.Name, err)
				continue
			}
		}
		if (v.Parts == nil) == (v.Hex == nil) {
			t.Fatalf("%s: a vector has parts or hex", v.Name)
		}
		prompt := []byte(strings.Join(v.Parts, ""))
		if v.Hex != nil {
			if prompt, err = hex.DecodeString(*v.Hex); err != nil {
				t.Fatal(err)
			}
		}
		got := Check(context.Background(), prompt, s)
		if got.Verdict != v.Verdict || !slices.Equal(got.ClassNames(), v.Classes) {
			t.Errorf("%s: got %s %v, want %s %v", v.Name, got.Verdict, got.ClassNames(), v.Verdict, v.Classes)
		}
	}
}
