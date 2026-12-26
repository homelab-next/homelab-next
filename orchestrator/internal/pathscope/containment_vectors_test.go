// SPDX-License-Identifier: Apache-2.0

package pathscope

import (
	"encoding/json"
	"os"
	"path"
	"testing"
)

// containmentVectors is the repository's own conformance/fixtures/path_containment_vectors.json,
// which the Python tests generate from homelabnext._paths.escape; it is read in place.
const containmentVectors = "../../../conformance/fixtures/path_containment_vectors.json"

// TestWithinMatchesTheContainmentVectors holds Within to the vectors the text alone decides: the
// others depend on links or on a path being absolute, which Within, given names, never judges.
func TestWithinMatchesTheContainmentVectors(t *testing.T) {
	data, err := os.ReadFile(containmentVectors)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Root    string `json:"root"`
		Vectors []struct {
			Name      string  `json:"name"`
			Candidate string  `json:"candidate"`
			Refused   *string `json:"refused"`
			Lexical   bool    `json:"lexical"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	inside, outside := 0, 0
	for _, v := range doc.Vectors {
		if !v.Lexical {
			continue
		}
		want := v.Refused == nil
		if want {
			inside++
		} else {
			outside++
		}
		if got := Within(path.Join(doc.Root, v.Candidate), []string{doc.Root}); got != want {
			t.Errorf("%s: Within(%q) = %v, the vectors say %v", v.Name, v.Candidate, got, want)
		}
	}
	if inside == 0 || outside == 0 {
		t.Fatalf("lexical vectors: %d inside, %d outside: both kinds are needed", inside, outside)
	}
}
