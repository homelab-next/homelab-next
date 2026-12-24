// SPDX-License-Identifier: Apache-2.0

package pathin

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fuzzseed"
)

// FuzzClean (ADR-0048 decision 1). The property, in words: WHATEVER COMES IN AS A PATH, THE
// RESULT LIES INSIDE THE FOLDER OR THE CALL IS REFUSED; and a path that is already a clean name
// below the folder is accepted as it is. textOnly is the deliberately wrong implementation (it
// refuses a ".." only at the start), and TestFuzzCleanPropertyCanFail proves the property fails
// for it.

type cleaner func(rel string) (string, bool)

const folder = "/srv/folder"

func cleanProperty(clean cleaner, rel string) error {
	got, ok := clean(rel)
	plain := isPlain(strings.TrimPrefix(rel, "/"))
	if !ok {
		if got != "" {
			return fmt.Errorf("%q is refused and still gives %q", rel, got)
		}
		if plain {
			return fmt.Errorf("%q is a clean name below the folder and is refused", rel)
		}
		return nil
	}
	joined := filepath.Join(folder, got)
	if !strings.HasPrefix(joined, folder+"/") {
		return fmt.Errorf("%q gives %q, which is %q: not inside the folder", rel, got, joined)
	}
	if joined != folder+"/"+got || !isPlain(got) {
		return fmt.Errorf("%q gives %q, which is not a clean relative path", rel, got)
	}
	if plain && got != strings.TrimPrefix(rel, "/") {
		return fmt.Errorf("%q is already clean and comes out as %q", rel, got)
	}
	if !Under(joined, folder) || !Below(got) {
		return fmt.Errorf("%q gives %q, which Under or Below does not hold to be inside", rel, got)
	}
	return nil
}

// isPlain is the reference: segments that are names, none of them empty, "." or "..", and no NUL.
func isPlain(p string) bool {
	if p == "" || strings.ContainsRune(p, 0) {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// textOnly is the wrong implementation: it looks for ".." only at the start and never cleans.
func textOnly(rel string) (string, bool) {
	p := strings.TrimPrefix(rel, "/")
	if strings.HasPrefix(p, "..") {
		return "", false
	}
	return p, p != ""
}

var cleanSeeds = []string{
	"file", "a/b/file", "/file", "//file", "a//b", "./a", "a/.", "a/", "", ".", "/", "..", "../x",
	"a/..", "a/../..", "a/../../x", "a/b/../c", "/../x", "/etc/passwd", "//etc/passwd",
	"..x", "x..", "...", "a\x00b", "\x00", "../\x00",
	strings.Repeat("n", 5000), strings.Repeat("d/", 2000) + "f", strings.Repeat("../", 2000),
	`..\x`, `a\..\..\x`, `a/..\../x`, "\\",
	"\u2024\u2024/x", "\uff0e\uff0e/x", "a\u2215..\u2215b", "\uff0fetc\uff0fpasswd", "a\u200b/../x",
	"\xc0\xae\xc0\xae/x",
}

func FuzzClean(f *testing.F) {
	for _, s := range cleanSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, rel string) {
		if err := cleanProperty(Clean, rel); err != nil {
			t.Fatal(err)
		}
	})
}

func TestFuzzCleanPropertyCanFail(t *testing.T) {
	seeds := slices.Clone(fuzzseed.Corpus(t, "FuzzClean"))
	for _, s := range cleanSeeds {
		seeds = append(seeds, []any{s})
	}
	with := func(c cleaner) func([]any) error {
		return func(a []any) error { return cleanProperty(c, a[0].(string)) }
	}
	fuzzseed.HoldsAndCanFail(t, seeds, with(Clean), with(textOnly))
}
