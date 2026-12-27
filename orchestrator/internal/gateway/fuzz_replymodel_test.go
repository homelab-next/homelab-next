// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"fmt"
	"testing"
	"unicode/utf8"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fuzzseed"
)

// --- FuzzNamesModel ---

// modelRef says whether a reply whose top-level model values are vals names want.
type modelRef func(vals []string, want string) bool

func isString(raw, want string) bool {
	var v any
	return json.Unmarshal([]byte(raw), &v) == nil && v == any(want)
}

// everyModel is the reference: there is a model, and every one is the string want.
func everyModel(vals []string, want string) bool {
	for _, v := range vals {
		if !isString(v, want) {
			return false
		}
	}
	return len(vals) > 0
}

// lastModel is the wrong reference: only the one a decoder keeps.
func lastModel(vals []string, want string) bool {
	return len(vals) > 0 && isString(vals[len(vals)-1], want)
}

// namesModelProperty: on any bytes, topLevel and namesModel say the reply names want exactly when
// the reference does over the decoder's own reading of it, and what goes to the log is bounded and
// there only for a model that differs. want is never empty (a deployment has a model).
func namesModelProperty(ref modelRef, data []byte, want string) error {
	if want == "" || !utf8.ValidString(want) {
		return nil
	}
	var vals []string
	if json.Valid(data) {
		members, _ := decoderMembers(data)
		for _, m := range members {
			if m.key == "model" {
				vals = append(vals, m.raw)
			}
		}
	}
	spans, _, _ := topLevel(data, "model")
	found, same := namesModel(data, spans["model"], want)
	if same != ref(vals, want) {
		return fmt.Errorf("namesModel(%q, %q) = %v, the models are %q", data, want, same, vals)
	}
	if len(found) > maxLoggedModel || (found != "" && (same || len(vals) == 0)) {
		return fmt.Errorf("namesModel(%q, %q) logs %q (same %v)", data, want, found, same)
	}
	return nil
}

var namesModelSeeds = [][]any{
	{[]byte(`{"model":"m","choices":[]}`), "m"},
	{[]byte(`{"model":"other","choices":[]}`), "m"},
	{[]byte(`{"model":"other","model":"m"}`), "m"},
	{[]byte(`{"\u006dodel":"\u006d"}`), "m"},
	{[]byte(`{"model":null}`), "null"},
	{[]byte(`{"model":["m"],"choices":[{"model":"m"}]}`), "m"},
	{[]byte(`{"choices":[{"model":"m"}]}`), "m"},
	{[]byte(`["model","m"]`), "m"},
	{[]byte(`{"model":"m"`), "m"},
}

func FuzzNamesModel(f *testing.F) {
	for _, s := range namesModelSeeds {
		f.Add(s[0].([]byte), s[1].(string))
	}
	f.Fuzz(func(t *testing.T, data []byte, want string) {
		if err := namesModelProperty(everyModel, data, want); err != nil {
			t.Fatal(err)
		}
	})
}

func namesModelWith(r modelRef) func([]any) error {
	return func(a []any) error { return namesModelProperty(r, a[0].([]byte), a[1].(string)) }
}

func TestFuzzNamesModelPropertyCanFail(t *testing.T) {
	fuzzseed.HoldsAndCanFail(t, append(fuzzseed.Corpus(t, "FuzzNamesModel"), namesModelSeeds...),
		namesModelWith(everyModel), namesModelWith(lastModel))
}
