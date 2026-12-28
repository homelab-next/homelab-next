// SPDX-License-Identifier: Apache-2.0

// Package credmask masks credentials in text before a model sees it (PRJ-083). The pattern list is
// data, credentials.json, embedded here and read by the Python reference, homelabnext/credential_mask.py,
// from a byte-identical copy (homelabnext/credential_patterns.json; both test suites hold the two
// equal and run the same vectors, conformance/fixtures/credential_mask_vectors.json).
//
// A credential becomes the replacement text; keys and structure stay. Only a count is returned: a
// value is never logged or kept. Standard library only (the gateway's rule, ADR-0026).
package credmask

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:embed credentials.json
var embedded []byte

// keyPrefix is what {key} in a pattern stands for: a name (at most 48 characters, so a long run of
// name characters costs nothing quadratic in the Python copy) ending in one of the data's key names.
const keyPrefix = `[A-Za-z0-9_.-]{0,48}`

type pattern struct {
	id    string
	re    *regexp.Regexp
	group int // 0: the whole match
	// of a block ("unclosed" in the data): behind the last match of end, short matches what re
	// does; anchored is re held to the start of the text. All nil for any other pattern.
	end, short, anchored *regexp.Regexp
}

// matches is re.FindAllStringSubmatchIndex(s, -1), in time that grows with the text's length for a
// block too: with no end behind it, re would search the whole rest of the text from every opening.
func (p pattern) matches(s string) [][]int {
	if p.end == nil {
		return p.re.FindAllStringSubmatchIndex(s, -1)
	}
	last := -1
	if ends := p.end.FindAllStringIndex(s, -1); ends != nil {
		last = ends[len(ends)-1][0]
	}
	var out [][]int
	for pos := 0; pos < len(s); {
		loc := p.short.FindStringSubmatchIndex(s[pos:])
		if loc == nil {
			break
		}
		base := pos
		if at := pos + loc[0]; at < last {
			if full := p.anchored.FindStringSubmatchIndex(s[at:]); full != nil {
				loc, base = full, at
			}
		}
		for i := range loc {
			if loc[i] >= 0 {
				loc[i] += base
			}
		}
		out = append(out, loc)
		pos = loc[1]
	}
	return out
}

// Masker applies the pattern list. It is safe for concurrent use.
type Masker struct {
	replacement string
	keyRe       *regexp.Regexp
	keep        map[string]bool
	keepMatches []*regexp.Regexp
	namesRe     *regexp.Regexp
	patterns    []pattern
}

type file struct {
	Version     int      `json:"version"`
	Replacement string   `json:"replacement"`
	KeyNames    []string `json:"key_names"`
	KeepValues  []string `json:"keep_values"`
	KeepMatches []string `json:"keep_matches"`
	Patterns    []struct {
		ID    string `json:"id"`
		Regex string `json:"regex"`
		Group string `json:"group"`
		// End and Regex of a block's shortcut, see pattern.matches
		Unclosed *struct {
			End   string `json:"end"`
			Regex string `json:"regex"`
		} `json:"unclosed"`
	} `json:"patterns"`
}

// New builds a Masker from a pattern file's bytes.
func New(data []byte) (*Masker, error) {
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("credmask: %w", err)
	}
	if f.Version != 1 || f.Replacement == "" || len(f.KeyNames) == 0 || len(f.Patterns) == 0 {
		return nil, fmt.Errorf("credmask: the pattern file is not version 1 with a replacement, key names and patterns")
	}
	names := `(?:` + strings.Join(f.KeyNames, "|") + `)`
	m := &Masker{replacement: f.Replacement, keep: map[string]bool{}}
	var err error
	if m.keyRe, err = regexp.Compile(`(?i)^` + keyPrefix + names + `$`); err != nil {
		return nil, fmt.Errorf("credmask: key names: %w", err)
	}
	for _, v := range f.KeepValues {
		m.keep[strings.ToLower(v)] = true
	}
	if m.namesRe, err = regexp.Compile(`(?i)` + names); err != nil {
		return nil, fmt.Errorf("credmask: key names: %w", err)
	}
	for _, k := range f.KeepMatches {
		re, err := regexp.Compile(k)
		if err != nil {
			return nil, fmt.Errorf("credmask: keep_matches: %w", err)
		}
		m.keepMatches = append(m.keepMatches, re)
	}
	for _, p := range f.Patterns {
		re, err := regexp.Compile(strings.ReplaceAll(p.Regex, "{key}", keyPrefix+names))
		if err != nil {
			return nil, fmt.Errorf("credmask: pattern %s: %w", p.ID, err)
		}
		g := 0
		if p.Group != "" {
			if g = re.SubexpIndex(p.Group); g < 0 {
				return nil, fmt.Errorf("credmask: pattern %s has no group %s", p.ID, p.Group)
			}
		}
		c := pattern{id: p.ID, re: re, group: g}
		if u := p.Unclosed; u != nil {
			// a block has a fixed opening, so it needs no {key} and reads a part of a text alike
			if c.end, err = regexp.Compile(u.End); err == nil {
				c.short, err = regexp.Compile(u.Regex)
			}
			if err == nil {
				c.anchored, err = regexp.Compile(`^(?:` + p.Regex + `)`)
			}
			if err != nil {
				return nil, fmt.Errorf("credmask: pattern %s: %w", p.ID, err)
			}
			if !slices.Equal(c.short.SubexpNames(), re.SubexpNames()) {
				return nil, fmt.Errorf("credmask: pattern %s: the unclosed form has other groups", p.ID)
			}
		}
		m.patterns = append(m.patterns, c)
	}
	return m, nil
}

var (
	defaultOnce sync.Once
	defaultM    *Masker
	defaultErr  error
)

// Default is the Masker of the embedded pattern list.
func Default() (*Masker, error) {
	defaultOnce.Do(func() { defaultM, defaultErr = New(embedded) })
	return defaultM, defaultErr
}

// Embedded returns the embedded pattern file's bytes (a test compares it with the Python copy).
func Embedded() []byte { return bytes.Clone(embedded) }

// Replacement is the text a credential becomes.
func (m *Masker) Replacement() string { return m.replacement }

// leaveAlone: a value that is empty, a placeholder word, or already masked.
func (m *Masker) leaveAlone(v string) bool {
	t := strings.Trim(strings.TrimSpace(v), `"'`)
	return t == "" || m.keep[strings.ToLower(t)] || strings.Contains(v, m.replacement)
}

// keepMatch: a whole match that is no credential (a sudo tag and its command). The group "next" is
// what the match holds of a following line written as an escape, and must name no key.
func (m *Masker) keepMatch(matched string) bool {
	for _, re := range m.keepMatches {
		g := re.FindStringSubmatch(matched)
		if g == nil {
			continue
		}
		if i := re.SubexpIndex("next"); i < 0 || !m.namesRe.MatchString(g[i]) {
			return true
		}
	}
	return false
}

// span is a place in a text, from lo up to hi.
type span struct{ lo, hi int }

// Text masks s and returns the result and the number of replacements made (one for credentials
// that lie in one another).
func (m *Masker) Text(s string) (string, int) {
	spans := m.find(s)
	if len(spans) == 0 {
		return s, 0
	}
	slices.SortFunc(spans, func(a, b span) int { return cmp.Compare(a.lo, b.lo) })
	var b strings.Builder
	n, last := 0, 0
	for i := 0; i < len(spans); n++ {
		lo, hi := spans[i].lo, spans[i].hi
		for i++; i < len(spans) && spans[i].lo < hi; i++ {
			hi = max(hi, spans[i].hi)
		}
		b.WriteString(s[last:lo])
		b.WriteString(m.replacement)
		last = hi
	}
	b.WriteString(s[last:])
	return b.String(), n
}

func (m *Masker) hits(p pattern, s string) []span {
	var out []span
	for _, loc := range p.matches(s) {
		lo, hi := loc[2*p.group], loc[2*p.group+1]
		if lo < 0 || m.leaveAlone(s[lo:hi]) || m.keepMatch(s[loc[0]:loc[1]]) {
			continue
		}
		out = append(out, span{lo, hi})
	}
	return out
}

// find returns the places of given to mask. Each pattern reads the text twice over: with the finds of
// the patterns before it replaced, and as it was given. The second reading is what keeps a
// credential that lies inside another one's value: the replaced text would end that value, or make
// it look masked already.
func (m *Masker) find(given string) []span {
	var spans []span
	s := given
	var at []int // once something is replaced: each byte's place in given, -1 for a replacement's
	for _, p := range m.patterns {
		if at != nil {
			spans = append(spans, m.hits(p, given)...)
		}
		hits := m.hits(p, s)
		if len(hits) == 0 {
			continue
		}
		if at == nil {
			at = make([]int, len(s))
			for i := range at {
				at[i] = i
			}
		}
		var b strings.Builder
		moved := make([]int, 0, len(at))
		last := 0
		for _, h := range hits {
			lo, hi := h.lo, h.hi
			for lo < hi && at[lo] < 0 {
				lo++
			}
			for hi > lo && at[hi-1] < 0 {
				hi--
			}
			if lo < hi {
				spans = append(spans, span{at[lo], at[hi-1] + 1})
			}
			b.WriteString(s[last:h.lo])
			b.WriteString(m.replacement)
			moved = append(moved, at[last:h.lo]...)
			for range len(m.replacement) {
				moved = append(moved, -1)
			}
			last = h.hi
		}
		b.WriteString(s[last:])
		s = b.String()
		at = append(moved, at[last:]...)
	}
	return spans
}

// Field masks one JSON value, raw, that is the value of the member named key ("" for none). A string
// that is the value of a credential-named member is replaced whole; every other string is masked as
// text; keys, numbers and structure are kept. With nothing to mask, raw is returned as it came.
func (m *Masker) Field(key string, raw json.RawMessage) (json.RawMessage, int, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, 0, fmt.Errorf("credmask: %w", err)
	}
	out, n := m.walk(key, v)
	if n == 0 {
		return raw, 0, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return nil, 0, fmt.Errorf("credmask: %w", err)
	}
	return json.RawMessage(bytes.TrimRight(buf.Bytes(), "\n")), n, nil
}

func (m *Masker) walk(key string, v any) (any, int) {
	switch t := v.(type) {
	case string:
		if key != "" && m.keyRe.MatchString(key) {
			if m.leaveAlone(t) {
				return t, 0
			}
			return m.replacement, 1
		}
		s, n := m.Text(t)
		return s, n
	case []any:
		total := 0
		for i, e := range t {
			var n int
			t[i], n = m.walk("", e)
			total += n
		}
		return t, total
	case map[string]any:
		total := 0
		for k, e := range t {
			var n int
			t[k], n = m.walk(k, e)
			total += n
		}
		return t, total
	}
	return v, 0
}
