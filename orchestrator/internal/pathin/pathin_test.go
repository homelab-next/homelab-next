// SPDX-License-Identifier: Apache-2.0

package pathin

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestUnder(t *testing.T) {
	for _, c := range []struct {
		p, dir string
		want   bool
	}{
		{"a/b", "a/b", true},
		{"a/b/c", "a/b", true},
		{"a/bc", "a/b", false},
		{"a", "a/b", false},
		{"/in/out", "/in", true},
		{"/inside", "/in", false},
		{"/anything", "/", true},
		{"/", "/", true},
	} {
		if got := Under(c.p, c.dir); got != c.want {
			t.Errorf("Under(%q, %q) = %v, want %v", c.p, c.dir, got, c.want)
		}
	}
}

func TestHasDotDot(t *testing.T) {
	for p, want := range map[string]bool{"..": true, "a/../b": true, "/..": true, "a..b": false, "...": false, `a\..`: false, "": false} {
		if got := HasDotDot(p); got != want {
			t.Errorf("HasDotDot(%q) = %v, want %v", p, got, want)
		}
	}
}

// secondCopies reports each place in src that spells the containment rule by hand: a "..", "../"
// or "/.." string, a call of filepath.IsLocal or filepath.Rel, or a strings.HasPrefix against a
// folder with "/" appended.
func secondCopies(name string, src any) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, 0)
	if err != nil {
		return nil, err
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind != token.STRING && x.Kind != token.CHAR {
				return true
			}
			if s, err := strconv.Unquote(x.Value); err == nil && slices.Contains([]string{"..", "../", "/..", "/../"}, s) {
				out = append(out, fset.Position(x.Pos()).String()+": "+x.Value)
			}
		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			call := pkg.Name + "." + sel.Sel.Name
			if call == "filepath.IsLocal" || call == "filepath.Rel" || (call == "strings.HasPrefix" && len(x.Args) == 2 && endsInSlash(x.Args[1])) {
				out = append(out, fset.Position(x.Pos()).String()+": "+call)
			}
		}
		return true
	})
	return out, nil
}

// endsInSlash reports whether e is something + "/".
func endsInSlash(e ast.Expr) bool {
	b, ok := e.(*ast.BinaryExpr)
	if !ok || b.Op != token.ADD {
		return false
	}
	l, ok := b.Y.(*ast.BasicLit)
	return ok && (l.Value == `"/"` || l.Value == "`/`")
}

// notTheRule names the files whose match is not a containment decision, with why.
var notTheRule = map[string]string{
	"internal/queue/events.go": "refuses \"..\" anywhere in a model name, which is an opaque name and not a path",
}

func TestNoSecondCopyOfTheRule(t *testing.T) {
	const module = "../.."
	seen := map[string]bool{}
	files := 0
	err := filepath.WalkDir(module, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(strings.TrimPrefix(p, module+"/"))
		if d.IsDir() {
			if d.Name() == "testdata" || d.Name() == "vendor" || rel == "internal/pathin" || rel == "tools" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		files++
		found, err := secondCopies(p, nil)
		if err != nil {
			return err
		}
		if len(found) == 0 {
			return nil
		}
		if _, ok := notTheRule[rel]; ok {
			seen[rel] = true
			return nil
		}
		t.Errorf("%s decides by itself whether a path stays inside a folder; use package pathin:\n  %s", rel, strings.Join(found, "\n  "))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 50 {
		t.Fatalf("only %d Go files read: the walk is not looking at the module", files)
	}
	for rel := range notTheRule {
		if !seen[rel] {
			t.Errorf("notTheRule names %s, which matches nothing: remove the entry", rel)
		}
	}
}

// The finder finds each shape, so a clean module means something.
func TestSecondCopiesAreFound(t *testing.T) {
	for name, body := range map[string]string{
		"a compare":        `_ = p == ".."`,
		"a prefix":         `_ = strings.HasPrefix(p, "../")`,
		"a segment rune":   `_ = strings.Contains(p, "/..")`,
		"is local":         `_ = filepath.IsLocal(p)`,
		"rel":              `_, _ = filepath.Rel(d, p)`,
		"prefix and slash": `_ = strings.HasPrefix(p, d+"/")`,
	} {
		found, err := secondCopies("x.go", "package x\nfunc f(p, d string) {\n"+body+"\n}\n")
		if err != nil || len(found) == 0 {
			t.Errorf("%s: found %v, %v", name, found, err)
		}
	}
	if found, _ := secondCopies("x.go", "package x\n// a comment about ..\nvar s = \"a..b\"\n"); len(found) != 0 {
		t.Errorf("a comment or a name is not the rule: %v", found)
	}
}
