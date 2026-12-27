// SPDX-License-Identifier: Apache-2.0

package pathin

import (
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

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

// FuzzClipPath (ADR-0048 decision 1). The property, in words: A SHORT PATH COMES BACK AS IT IS, A
// LONG ONE AS ITS OWN BEGINNING AND ITS TRUE LENGTH, AND NO CHARACTER IS SPLIT. onBytes is the
// deliberately wrong implementation (it cuts wherever the limit falls).

type clipper func(p string) string

func clipProperty(clip clipper, p string) error {
	got := clip(p)
	if len(p) <= maxEchoedPath {
		if got != p {
			return fmt.Errorf("%d bytes fit and come back as %q", len(p), got)
		}
		return nil
	}
	kept, ok := strings.CutSuffix(got, fmt.Sprintf("...[%d bytes]", len(p)))
	if !ok {
		return fmt.Errorf("%d bytes were cut and %q does not end in their number", len(p), got)
	}
	if !strings.HasPrefix(p, kept) || len(kept) > maxEchoedPath || len(kept) < maxEchoedPath-utf8.UTFMax {
		return fmt.Errorf("%d bytes were cut to %d, which is not their beginning up to the limit", len(p), len(kept))
	}
	if utf8.ValidString(p) && !utf8.ValidString(got) {
		return fmt.Errorf("a character is split: %q", got[max(0, len(kept)-utf8.UTFMax):])
	}
	return nil
}

func onBytes(p string) string {
	if len(p) <= maxEchoedPath {
		return p
	}
	return fmt.Sprintf("%s...[%d bytes]", p[:maxEchoedPath], len(p))
}

var clipSeeds = []string{
	"", "a/b", strings.Repeat("a", maxEchoedPath), strings.Repeat("a", maxEchoedPath+1),
	strings.Repeat("a", maxEchoedPath-1) + "\u00e9", strings.Repeat("a", maxEchoedPath-2) + "\u20ac/x",
	strings.Repeat("a", maxEchoedPath-1) + "\U0001f600", strings.Repeat("\U0001f600", 100),
	"a" + strings.Repeat("\u20ac", 5000), strings.Repeat("\x80", 300), strings.Repeat("\xff", 300),
	strings.Repeat("a", 250) + "...[257 bytes]",
}

func FuzzClipPath(f *testing.F) {
	for _, s := range clipSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if err := clipProperty(ClipPath, p); err != nil {
			t.Fatal(err)
		}
	})
}

func TestFuzzClipPathPropertyCanFail(t *testing.T) {
	seeds := slices.Clone(fuzzseed.Corpus(t, "FuzzClipPath"))
	for _, s := range clipSeeds {
		seeds = append(seeds, []any{s})
	}
	with := func(c clipper) func([]any) error {
		return func(a []any) error { return clipProperty(c, a[0].(string)) }
	}
	fuzzseed.HoldsAndCanFail(t, seeds, with(ClipPath), with(onBytes))
}

// FuzzInside (ADR-0048 decision 1). The property, in words: UNDER SAYS YES EXACTLY WHEN EVERY
// SEGMENT OF THE FOLDER BEGINS THE PATH, AND BELOW EXACTLY WHEN THE PATH NAMES SOMETHING INSIDE THE
// FOLDER IT IS RELATIVE TO. Both are asked about cleaned paths, as their callers do. asText and
// notDotDot are the deliberately wrong implementations: the one compares letters ("a/b" holds
// "a/bc"), the other refuses only what begins with two dots.

type insider struct {
	under func(p, dir string) bool
	below func(clean string) bool
}

func insideProperty(in insider, p, dir string) error {
	c, d := path.Clean(p), path.Clean(dir)
	if got, want := in.below(c), filepath.IsLocal(c) && c != "."; got != want {
		return fmt.Errorf("below(%q) is %v, want %v", c, got, want)
	}
	pairs := [][2]string{{path.Clean("/" + p), path.Clean("/" + dir)}}
	if filepath.IsLocal(c) && filepath.IsLocal(d) && d != "." {
		pairs = append(pairs, [2]string{c, d})
	}
	for _, x := range pairs {
		if got, want := in.under(x[0], x[1]), beginsWith(x[0], x[1]); got != want {
			return fmt.Errorf("under(%q, %q) is %v, want %v", x[0], x[1], got, want)
		}
	}
	return nil
}

// beginsWith is the reference: the folder's names are the first names of the path.
func beginsWith(p, dir string) bool {
	names := func(s string) []string {
		return slices.DeleteFunc(strings.Split(s, "/"), func(n string) bool { return n == "" })
	}
	have, want := names(p), names(dir)
	return len(have) >= len(want) && slices.Equal(have[:len(want)], want)
}

func asText(p, dir string) bool { return strings.HasPrefix(p, dir) }

func notDotDot(clean string) bool { return clean != "." && !strings.HasPrefix(clean, "..") }

var insideSeeds = [][2]string{
	{"a/b", "a/b"}, {"a/b/c", "a/b"}, {"a/bc", "a/b"}, {"a", "a/b"}, {"", ""}, {"/", "/"}, {"a", "/"},
	{"../a", "a"}, {"a/../../b", "b"}, {"..x/y", "..x"}, {"/a/b", "a"}, {"a//b/", "a/"}, {".", "a"},
	{"a\x00/b", "a"}, {"\u2024\u2024/x", "\u2024\u2024"}, {strings.Repeat("d/", 2000) + "f", "d/d"},
}

func FuzzInside(f *testing.F) {
	for _, s := range insideSeeds {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, p, dir string) {
		if err := insideProperty(insider{Under, Below}, p, dir); err != nil {
			t.Fatal(err)
		}
	})
}

func TestFuzzInsidePropertyCanFail(t *testing.T) {
	seeds := slices.Clone(fuzzseed.Corpus(t, "FuzzInside"))
	for _, s := range insideSeeds {
		seeds = append(seeds, []any{s[0], s[1]})
	}
	with := func(in insider) func([]any) error {
		return func(a []any) error { return insideProperty(in, a[0].(string), a[1].(string)) }
	}
	yes := func(string) bool { return true }
	for _, wrong := range []insider{
		{asText, Below}, {Under, notDotDot},
		{func(string, string) bool { return true }, Below}, {Under, yes},
	} {
		fuzzseed.HoldsAndCanFail(t, seeds, with(insider{Under, Below}), with(wrong))
	}
}
