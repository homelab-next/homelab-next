// SPDX-License-Identifier: Apache-2.0

// Package pathin is the one rule for whether a path stays inside a folder, judged on the path's
// text. Every other package asks it instead of spelling ".." checks of its own
// (TestNoSecondCopyOfTheRule fails on a new one).
//
// It reads no filesystem, so it says nothing about links: what a path reaches on disk is package
// safefs's (or os.Root's) to hold. Paths are Unix paths: "/" is the one separator, and a
// backslash or a character that merely looks like a dot or a slash is an ordinary part of a name.
package pathin

import (
	"fmt"
	"path"
	"strings"
	"unicode/utf8"
)

// Climbs reports whether a cleaned relative path (path.Clean's result) leaves the folder it is
// relative to.
func Climbs(clean string) bool { return clean == ".." || strings.HasPrefix(clean, "../") }

// Below reports whether a cleaned path names something strictly below the folder it is relative
// to: not the folder itself ("."), not above it, and not absolute.
func Below(clean string) bool {
	return clean != "" && clean != "." && !strings.HasPrefix(clean, "/") && !Climbs(clean)
}

// Clean reads rel as a caller's path under a folder: one leading "/" is dropped (an
// absolute-looking path is read under the folder), then path.Clean. ok is false, and the result
// "", when what is left does not name something below the folder or holds a NUL.
func Clean(rel string) (clean string, ok bool) {
	clean = path.Clean(strings.TrimPrefix(rel, "/"))
	if !Below(clean) || strings.ContainsRune(clean, 0) {
		return "", false
	}
	return clean, true
}

// HasDotDot reports whether p, as written, holds a ".." segment, even one that cleaning would
// cancel ("a/x/../b" is "a/b" to path.Clean and another file to the system when x is a link).
func HasDotDot(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// IsDots reports whether name is "." or "..": the two names that are not a file of their folder.
func IsDots(name string) bool { return name == "." || name == ".." }

// Under reports whether p is dir or lies under it, segment by segment ("a/b" is not under
// "a/bc"). Both are cleaned paths of the same kind (both absolute, or both relative to one folder).
func Under(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// maxEchoedPath bounds a caller's path quoted back in an error, so a huge path does not become a
// huge error on every call.
const maxEchoedPath = 256

// ClipPath bounds a caller's path for an error message; it does not clean it. A path of at most
// maxEchoedPath bytes comes back as it is. A longer one is cut there, on a rune boundary, with a
// marker giving its full length; bytes that are no UTF-8 cost at most the length of one rune.
func ClipPath(p string) string {
	if len(p) <= maxEchoedPath {
		return p
	}
	cut := maxEchoedPath
	for cut > maxEchoedPath-utf8.UTFMax && !utf8.RuneStart(p[cut]) {
		cut--
	}
	return fmt.Sprintf("%s...[%d bytes]", p[:cut], len(p))
}
