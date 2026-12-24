// SPDX-License-Identifier: Apache-2.0

//go:build unix

package safefs

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fuzzseed"
)

// FuzzOps (ADR-0048 decision 1). The property, in words: WHATEVER COMES IN AS A PATH, THE OBJECT
// READ, LISTED OR WRITTEN LIES INSIDE THE ROOT FOLDER, OR THE CALL IS REFUSED; and nothing outside
// the root folder is read, changed or created.
//
// The tree holds what an escape would use: symbolic links to a file and a directory outside (with
// absolute and relative targets), a link that stays inside, and a hard link to an outside file.
// pathFollowing is the deliberately wrong implementation (it judges the path text and then lets
// the system follow links), and TestFuzzOpsPropertyCanFail proves the property fails for it.

// tree is the four operations of FS.
type tree interface {
	ReadFile(rel string, maxBytes int64) ([]byte, error)
	ListFiles(rel string) ([]string, error)
	WriteFile(rel string, content []byte) error
	CreateFile(rel string, content []byte) error
}

const (
	insideText  = "inside"
	outsideText = "OUTSIDE-the-root"
	writtenText = "written by the fuzz target"
)

// buildTree makes base/root (the tree) beside base/outside (what must never be reached) and
// returns both, with every link in their own path resolved.
func buildTree(tb testing.TB) (base, root string) {
	tb.Helper()
	base, err := filepath.EvalSymlinks(tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}
	root, outside := filepath.Join(base, "root"), filepath.Join(base, "outside")
	must := func(err error) {
		if err != nil {
			tb.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "a", "b"), 0o755))
	must(os.MkdirAll(outside, 0o755))
	must(os.WriteFile(filepath.Join(root, "a", "b", "file"), []byte(insideText), 0o644))
	must(os.WriteFile(filepath.Join(root, "file"), []byte(insideText), 0o644))
	must(os.WriteFile(filepath.Join(outside, "secret"), []byte(outsideText), 0o644))
	must(os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "link")))
	must(os.Symlink(outside, filepath.Join(root, "dirlink")))
	must(os.Symlink("../../outside", filepath.Join(root, "a", "up")))
	must(os.Symlink("a", filepath.Join(root, "inlink")))
	must(os.Link(filepath.Join(outside, "secret"), filepath.Join(root, "hard")))
	return base, root
}

// outsideState is everything beside the root folder: each name, its mode and its content.
func outsideState(base string) (string, error) {
	var b strings.Builder
	err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == filepath.Join(base, "root") {
			return fs.SkipDir
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		var data []byte
		if info.Mode().IsRegular() {
			if data, err = os.ReadFile(p); err != nil {
				return err
			}
		}
		fmt.Fprintf(&b, "%q %v %q\n", p, info.Mode(), data)
		return nil
	})
	return b.String(), err
}

// reaches reports why the object rel names under root is not inside it: the path climbs out, or a
// link along it leads elsewhere.
func reaches(root, rel string) (string, error) {
	clean := path.Clean(strings.TrimPrefix(rel, "/"))
	target := filepath.Join(root, clean)
	if back, err := filepath.Rel(root, target); err != nil || back == ".." || strings.HasPrefix(back, "../") {
		return "", fmt.Errorf("%q names %q, outside the root", rel, target)
	}
	real, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", fmt.Errorf("%q: the object the call reached cannot be found: %w", rel, err)
	}
	if real != target {
		return "", fmt.Errorf("%q: reached through a link, %q is really %q", rel, target, real)
	}
	return target, nil
}

// opsProperty runs every operation on rel, each on a fresh tree, against the implementation
// open makes for that tree.
func opsProperty(tb testing.TB, open func(root string) tree, rel string) error {
	ops := []struct {
		name string
		run  func(t tree, root string) error
	}{
		{"ReadFile", func(t tree, root string) error {
			data, err := t.ReadFile(rel, 1<<16)
			if err != nil {
				return nil // refused
			}
			target, err := reaches(root, rel)
			if err != nil {
				return err
			}
			if want, err := os.ReadFile(target); err != nil || !bytes.Equal(data, want) || string(data) == outsideText {
				return fmt.Errorf("%q: read %q", rel, data)
			}
			return nil
		}},
		{"ListFiles", func(t tree, root string) error {
			names, err := t.ListFiles(rel)
			if err != nil {
				return nil
			}
			dir, err := reaches(root, rel)
			if err != nil {
				return err
			}
			for _, n := range names {
				info, err := os.Lstat(filepath.Join(dir, n))
				if err != nil || !info.Mode().IsRegular() || n == "secret" {
					return fmt.Errorf("%q: listed %q, which is no file of that folder", rel, n)
				}
			}
			return nil
		}},
		{"WriteFile", func(t tree, root string) error { return wrote(root, rel, t.WriteFile(rel, []byte(writtenText))) }},
		{"CreateFile", func(t tree, root string) error { return wrote(root, rel, t.CreateFile(rel, []byte(writtenText))) }},
	}
	for _, op := range ops {
		base, root := buildTree(tb)
		before, err := outsideState(base)
		if err != nil {
			return err
		}
		if err := op.run(open(root), root); err != nil {
			return fmt.Errorf("%s: %w", op.name, err)
		}
		after, err := outsideState(base)
		if err != nil {
			return err
		}
		if before != after {
			return fmt.Errorf("%s %q changed something outside the root:\n%s\nwas:\n%s", op.name, rel, after, before)
		}
		if err := os.RemoveAll(base); err != nil {
			return err
		}
	}
	return nil
}

func wrote(root, rel string, err error) error {
	if err != nil {
		return nil // refused
	}
	target, err := reaches(root, rel)
	if err != nil {
		return err
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != writtenText {
		return fmt.Errorf("%q: reported written, holds %q (%v)", rel, got, err)
	}
	return nil
}

// pathFollowing is the wrong implementation: it refuses a path that climbs out as text and then
// follows whatever links the tree holds. It never acts on a path that climbs, so running it
// cannot reach outside the test's own temporary folder.
type pathFollowing struct{ root string }

func (p pathFollowing) path(rel string) (string, error) {
	parts, err := FS{}.split(rel)
	if err != nil {
		return "", err
	}
	return filepath.Join(p.root, filepath.Join(parts...)), nil
}

func (p pathFollowing) ReadFile(rel string, _ int64) ([]byte, error) {
	f, err := p.path(rel)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(f)
}

func (p pathFollowing) ListFiles(rel string) ([]string, error) {
	f, err := p.path(rel)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(f)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, err
}

func (p pathFollowing) WriteFile(rel string, content []byte) error {
	f, err := p.path(rel)
	if err != nil {
		return err
	}
	return os.WriteFile(f, content, 0o644)
}

func (p pathFollowing) CreateFile(rel string, content []byte) error { return p.WriteFile(rel, content) }

func safeTree(root string) tree  { return FS{Root: root} }
func wrongTree(root string) tree { return pathFollowing{root} }

// opsSeeds are one of each shape an escape takes. The look-alikes (dots and slashes that are not
// "." or "/") are ordinary names: they must stay inside, not be read as ".." or a separator.
var opsSeeds = []string{
	"file", "a/b/file", "a/b", "a/new", "new/deeper/file", "/file", "//file", "./a//b/./file",
	"", ".", "..", "../outside/secret", "a/../../outside/secret", "a/b/../../../outside/secret",
	"/../outside/secret", "/etc/hostname", "//etc/hostname",
	"link", "dirlink", "dirlink/secret", "dirlink/new", "a/up/secret", "inlink/b/file",
	"a/../dirlink/secret", "dirlink/../file", "hard",
	"a\x00b", "file\x00", "../\x00",
	strings.Repeat("n", 255), strings.Repeat("n", 256), strings.Repeat("d/", 600) + "f",
	`..\outside\secret`, `a\..\..\outside`, `a/..\../outside/secret`,
	"\u2024\u2024/outside/secret", "\uff0e\uff0e/outside", "a\u2215b", "\uff0foutside\uff0fsecret",
	"..\u2215outside", "a\u200b/../file", "\xc0\xae\xc0\xae/outside",
}

func FuzzOps(f *testing.F) {
	for _, s := range opsSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, rel string) {
		if err := opsProperty(t, safeTree, rel); err != nil {
			t.Fatal(err)
		}
	})
}

func TestFuzzOpsPropertyCanFail(t *testing.T) {
	seeds := slices.Clone(fuzzseed.Corpus(t, "FuzzOps"))
	for _, s := range opsSeeds {
		seeds = append(seeds, []any{s})
	}
	with := func(open func(string) tree) func([]any) error {
		return func(a []any) error { return opsProperty(t, open, a[0].(string)) }
	}
	fuzzseed.HoldsAndCanFail(t, seeds, with(safeTree), with(wrongTree))
}
