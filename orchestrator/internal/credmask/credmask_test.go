// SPDX-License-Identifier: Apache-2.0

package credmask

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// The vectors and the Python copy of the pattern file are read in place, never copied (as the gateway's
// config vectors are). Every value in them is synthetic and built from fragments.
const (
	vectorsFile = "../../../conformance/fixtures/credential_mask_vectors.json"
	pythonCopy  = "../../../homelabnext/credential_patterns.json"
)

func mustMasker(t *testing.T) *Masker {
	t.Helper()
	m, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSharedVectors(t *testing.T) {
	data, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Replacement string `json:"replacement"`
		Cases       []struct {
			Name  string   `json:"name"`
			Input []string `json:"input"`
			Want  []string `json:"want"`
			Count int      `json:"count"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	m := mustMasker(t)
	if m.Replacement() != f.Replacement {
		t.Fatalf("replacement %q, vectors say %q", m.Replacement(), f.Replacement)
	}
	if len(f.Cases) < 25 {
		t.Fatalf("only %d vectors", len(f.Cases))
	}
	for _, c := range f.Cases {
		got, n := m.Text(strings.Join(c.Input, ""))
		if want := strings.Join(c.Want, ""); got != want || n != c.Count {
			t.Errorf("%s: got %q (%d), want %q (%d)", c.Name, got, n, want, c.Count)
		}
	}
}

func TestPythonCopyIsByteIdentical(t *testing.T) {
	py, err := os.ReadFile(pythonCopy)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(py, Embedded()) {
		t.Fatal("homelabnext/credential_patterns.json and credentials.json differ: change both")
	}
}

func TestFieldMasksStringsKeepsStructure(t *testing.T) {
	m := mustMasker(t)
	raw := json.RawMessage(`[{"role":"tool","content":"result: {\"password\": \"fake-pw-0001\"} <b>&"},` +
		`{"role":"user","content":"hello","n":1.50}]`)
	got, n, err := m.Field("messages", raw)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	want := `[{"content":"result: {\"password\": \"[redacted credential]\"} <b>&","role":"tool"},{"content":"hello","n":1.50,"role":"user"}]`
	if string(got) != want {
		t.Fatalf("got %s", got)
	}
}

func TestFieldNamedValueIsReplacedWhole(t *testing.T) {
	m := mustMasker(t)
	got, n, err := m.Field("api_key", json.RawMessage(`"fake-key-0001"`))
	if err != nil || n != 1 || string(got) != `"[redacted credential]"` {
		t.Fatalf("got %s %d %v", got, n, err)
	}
	got, n, _ = m.Field("max_tokens", json.RawMessage(`4096`))
	if n != 0 || string(got) != `4096` {
		t.Fatalf("got %s %d", got, n)
	}
}

func TestFieldWithNothingToMaskReturnsTheInputUntouched(t *testing.T) {
	m := mustMasker(t)
	raw := json.RawMessage(`{ "b" : 1,  "a" : "plain text" }`)
	got, n, err := m.Field("x", raw)
	if err != nil || n != 0 || string(got) != string(raw) {
		t.Fatalf("got %s %d %v", got, n, err)
	}
}

func TestBadFileIsRefused(t *testing.T) {
	for _, bad := range []string{`{`, `{"version":2}`,
		`{"version":1,"replacement":"x","key_names":["a"],"patterns":[{"id":"p","regex":"(","group":""}]}`,
		`{"version":1,"replacement":"x","key_names":["a"],"patterns":[{"id":"p","regex":"a","group":"nope"}]}`,
		`{"version":1,"replacement":"x","key_names":["a"],"keep_matches":["("],"patterns":[{"id":"p","regex":"a"}]}`,
		`{"version":1,"replacement":"x","key_names":["a"],"patterns":[{"id":"p","regex":"a","unclosed":{"end":"(","regex":"a"}}]}`} {
		if _, err := New([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// The gateway masks decoded strings: a sudo rule in a tool result keeps its command, the password
// beside it does not get through.
func TestFieldKeepsTheCommandOfASudoRule(t *testing.T) {
	m := mustMasker(t)
	raw := json.RawMessage(`[{"role":"tool","content":"a ALL=(root) NOPASSWD: \/usr\/bin\/true\npassword=fake-pw-0001"}]`)
	got, n, err := m.Field("messages", raw)
	want := `[{"content":"a ALL=(root) NOPASSWD: /usr/bin/true\npassword=[redacted credential]","role":"tool"}]`
	if err != nil || n != 1 || string(got) != want {
		t.Fatalf("got %s %d %v", got, n, err)
	}
}

func TestAKeyBlockIsMatchedAsByItsWholePattern(t *testing.T) {
	m := mustMasker(t)
	i := slices.IndexFunc(m.patterns, func(p pattern) bool { return p.id == "private-key-block" })
	p := m.patterns[i]
	begin, end := "-----BEGIN "+"PRIVATE KEY-----", "-----END "+"PRIVATE KEY-----"
	parts := []string{begin, end, "-----END CERTIFICATE-----", "QUJD\n", " text. ", "-----"}
	texts := []string{""}
	for range 6 {
		for _, t := range texts {
			for _, part := range parts {
				texts = append(texts, t+part)
			}
		}
		slices.Sort(texts)
		texts = slices.Compact(texts)
	}
	for _, text := range texts {
		got, want := p.matches(text), p.re.FindAllStringSubmatchIndex(text, -1)
		if !slices.EqualFunc(got, want, slices.Equal[[]int]) {
			t.Fatalf("%q: %v, the whole pattern finds %v", text, got, want)
		}
	}
}
