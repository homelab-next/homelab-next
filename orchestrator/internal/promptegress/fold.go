// SPDX-License-Identifier: Apache-2.0

package promptegress

// The screener reads a text twice: as given, and folded (format characters removed, every other
// non-ASCII character NFKC-normalised), so a full-width address or a token cut by a zero-width
// space is found. Go's standard library has no NFKC and the gateway takes no other library, so the
// mapping is data: fold.json, written by tools/prompt_egress_vectors.py from Python's own tables.

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

//go:embed fold.json
var foldData []byte

var nfkc, dropped = loadFold(foldData)

func loadFold(data []byte) (map[rune]string, []([2]rune)) {
	var f struct {
		Format [][2]int          `json:"format"`
		NFKC   map[string]string `json:"nfkc"`
	}
	if err := json.Unmarshal(data, &f); err != nil || len(f.Format) == 0 || len(f.NFKC) == 0 {
		panic("promptegress: fold.json cannot be read")
	}
	m := make(map[rune]string, len(f.NFKC))
	for k, v := range f.NFKC {
		n, err := strconv.ParseInt(k, 16, 32)
		if err != nil {
			panic("promptegress: fold.json: " + k)
		}
		m[rune(n)] = v
	}
	var r [][2]rune
	for _, p := range f.Format {
		r = append(r, [2]rune{rune(p[0]), rune(p[1])})
	}
	return m, r
}

func isFormat(r rune) bool {
	_, ok := slices.BinarySearchFunc(dropped, r, func(p [2]rune, r rune) int {
		switch {
		case p[1] < r:
			return -1
		case p[0] > r:
			return 1
		}
		return 0
	})
	return ok
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// folded is a folded text and, for each of its bytes, the span of the source character it came from.
type folded struct {
	s        string
	from, to []int32
}

func fold(text string) folded {
	var out strings.Builder
	out.Grow(len(text))
	f := folded{from: make([]int32, 0, len(text)), to: make([]int32, 0, len(text))}
	for i, r := range text {
		if r >= utf8.RuneSelf && isFormat(r) {
			continue
		}
		size := utf8.RuneLen(r)
		piece, ok := nfkc[r]
		if !ok {
			piece = text[i : i+size]
		}
		out.WriteString(piece)
		for range len(piece) {
			f.from, f.to = append(f.from, int32(i)), append(f.to, int32(i+size))
		}
	}
	f.s = out.String()
	return f
}

// union adds the hits of the folded pass to the plain ones, mapped back to the source, overlaps
// merged: the higher priority type labels the merged span, the plain pass on a tie.
func union(plain, extra []hit) []hit {
	type src struct {
		hit
		pass int
	}
	all := make([]src, 0, len(plain)+len(extra))
	for _, h := range plain {
		all = append(all, src{h, 0})
	}
	for _, h := range extra {
		all = append(all, src{h, 1})
	}
	slices.SortStableFunc(all, func(a, b src) int {
		switch {
		case a.start != b.start:
			return a.start - b.start
		case a.end != b.end:
			return b.end - a.end
		case a.typ != b.typ:
			return a.typ - b.typ
		}
		return a.pass - b.pass
	})
	var out []src
	for _, h := range all {
		if n := len(out); n > 0 && h.start < out[n-1].end {
			o := &out[n-1]
			if h.typ < o.typ || h.typ == o.typ && h.pass < o.pass {
				o.typ, o.value, o.pass = h.typ, h.value, h.pass
			}
			o.end = max(o.end, h.end)
			continue
		}
		out = append(out, h)
	}
	hits := make([]hit, len(out))
	for i, o := range out {
		hits[i] = o.hit
	}
	return hits
}
