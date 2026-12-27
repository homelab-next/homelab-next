// SPDX-License-Identifier: Apache-2.0

package schematest

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Only tests import the validator: it is test support, never part of what the controller runs.
func TestOnlyTestsImportIt(t *testing.T) {
	const self = "github.com/homelab-next/homelab-next/orchestrator/internal/schematest"
	fset := token.NewFileSet()
	err := filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == self {
				t.Errorf("%s imports %s", path, self)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Every schema directory loads, and an id schema resolves.
func TestLoad(t *testing.T) {
	v, err := Load("../../../schemas")
	if err != nil {
		t.Fatal(err)
	}
	r, err := v.ValidateStem("agent.job.failed", map[string]any{})
	if err != nil || len(r.Unsupported) > 0 || len(r.Errs) == 0 {
		t.Fatalf("an empty object against agent.job.failed = %+v, %v; want refused", r, err)
	}
	if _, err := Load(t.TempDir()); err == nil {
		t.Fatal("a directory with no schemas loaded")
	}
}

func TestDependentSchemas(t *testing.T) {
	v := &Validator{byID: map[string]any{}, patterns: map[string]*pattern{}}
	schema := map[string]any{"dependentSchemas": map[string]any{
		"budget": map[string]any{"required": []any{"outcome"}},
		"other":  map[string]any{"patternProperties": map[string]any{}},
	}}
	for _, c := range []struct {
		name   string
		schema any
		inst   any
		want   string
	}{
		{"the property is absent", schema, map[string]any{"a": 1.0}, "pass"},
		{"the whole object holds", schema, map[string]any{"budget": nil, "outcome": "x"}, "pass"},
		{"the whole object does not", schema, map[string]any{"budget": nil}, "fail"},
		{"not an object", schema, "budget", "pass"},
		{"a schema under it that cannot be judged", schema, map[string]any{"other": 1.0}, "unsupported"},
		{"no map of schemas", map[string]any{"dependentSchemas": []any{}}, map[string]any{}, "unsupported"},
	} {
		var r Result
		v.check(c.schema, "", c.inst, "$", &r)
		if got := failClosed(r); got != c.want {
			t.Errorf("%s: %s, want %s (%+v)", c.name, got, c.want, r)
		}
	}
}
