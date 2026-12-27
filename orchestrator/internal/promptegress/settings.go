// SPDX-License-Identifier: Apache-2.0

package promptegress

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// The modes.
const (
	ModeEnforce = "enforce"
	ModeObserve = "observe"
)

var errNoLetters = errors.New("a term has no letters or digits")

// Settings are the site's settings, the same JSON file the Python guard reads (so
// "hnx prompt-check held|show|release|withdraw --settings FILE" works on what the gateway holds).
type Settings struct {
	Mode                string
	MaxBytes            int
	RawLogMaxLines      int
	RawLogMaxShare      float64
	RawLogShareMinLines int
	HoldDir             string
	HoldMaxItems        int
	ReleaseDir          string
	OperatorUIDs        []int

	deny    []*denyTerm
	allowed map[string]bool
}

// Default is the built-in settings: enforce, nothing held, nothing released.
func Default() *Settings {
	return &Settings{Mode: ModeEnforce, MaxBytes: 1_000_000, RawLogMaxLines: 20, RawLogMaxShare: 0.5,
		RawLogShareMinLines: 5, HoldMaxItems: 50, allowed: map[string]bool{}}
}

type settingsFile struct {
	Mode                *string  `json:"mode"`
	MaxBytes            *int     `json:"max_bytes"`
	RawLogMaxLines      *int     `json:"raw_log_max_lines"`
	RawLogMaxShare      *float64 `json:"raw_log_max_share"`
	RawLogShareMinLines *int     `json:"raw_log_share_min_lines"`
	Denylist            []string `json:"denylist"`
	DenylistFile        *string  `json:"denylist_file"`
	Allow               []string `json:"allow"`
	HoldDir             *string  `json:"hold_dir"`
	HoldMaxItems        *int     `json:"hold_max_items"`
	ReleaseDir          *string  `json:"release_dir"`
	OperatorUIDs        []int    `json:"operator_uids"`
}

// Parse reads a settings object: unknown keys, a null and a value that cannot be used are errors.
// No error holds a deny-list term or an allowed value.
func Parse(data []byte) (*Settings, error) {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil || keys == nil {
		return nil, errors.New("settings must be a JSON object")
	}
	known := []string{"mode", "max_bytes", "raw_log_max_lines", "raw_log_max_share", "raw_log_share_min_lines",
		"denylist", "denylist_file", "allow", "hold_dir", "hold_max_items", "release_dir", "operator_uids"}
	for k, v := range keys {
		if !strings.Contains(" "+strings.Join(known, " ")+" ", " "+k+" ") {
			return nil, fmt.Errorf("unknown setting %q", k)
		}
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return nil, fmt.Errorf("%s: null is not a value", k)
		}
	}
	var f settingsFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, errors.New("a setting has a value of the wrong type")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("settings must be one JSON object")
	}
	s := Default()
	if f.Mode != nil {
		s.Mode = *f.Mode
	}
	if s.Mode != ModeEnforce && s.Mode != ModeObserve {
		return nil, errors.New("mode must be enforce or observe")
	}
	for _, n := range []struct {
		name string
		in   *int
		out  *int
	}{{"max_bytes", f.MaxBytes, &s.MaxBytes}, {"raw_log_max_lines", f.RawLogMaxLines, &s.RawLogMaxLines},
		{"raw_log_share_min_lines", f.RawLogShareMinLines, &s.RawLogShareMinLines},
		{"hold_max_items", f.HoldMaxItems, &s.HoldMaxItems}} {
		if n.in != nil {
			*n.out = *n.in
		}
		if *n.out < 1 {
			return nil, fmt.Errorf("%s must be a positive integer", n.name)
		}
	}
	if f.RawLogMaxShare != nil {
		s.RawLogMaxShare = *f.RawLogMaxShare
	}
	if !(s.RawLogMaxShare > 0 && s.RawLogMaxShare <= 1) {
		return nil, errors.New("raw_log_max_share must be a number above 0 and at most 1")
	}
	for _, d := range []struct {
		name string
		in   *string
		out  *string
	}{{"hold_dir", f.HoldDir, &s.HoldDir}, {"release_dir", f.ReleaseDir, &s.ReleaseDir}} {
		if d.in != nil {
			*d.out = *d.in
		}
		if *d.out != "" && !filepath.IsAbs(*d.out) {
			return nil, fmt.Errorf("%s must be an absolute path", d.name)
		}
	}
	for _, u := range f.OperatorUIDs {
		if u < 0 {
			return nil, errors.New("operator_uids must be a list of user ids")
		}
	}
	s.OperatorUIDs = f.OperatorUIDs
	for _, a := range f.Allow {
		if a == "" {
			return nil, errors.New("allow must be a list of non-empty strings")
		}
		s.allowed[a] = true
	}
	lines := f.Denylist
	for _, l := range lines {
		if l == "" {
			return nil, errors.New("denylist must be a list of non-empty strings")
		}
	}
	if f.DenylistFile != nil {
		data, err := os.ReadFile(*f.DenylistFile)
		if err != nil || !isUTF8(data) {
			return nil, errors.New("denylist_file cannot be read")
		}
		lines = append(lines, strings.FieldsFunc(string(data), lineBreak)...)
	}
	for i, l := range lines {
		t, err := compileTerm(l)
		if err != nil {
			// the line number only: the error of a regex engine would quote the term
			return nil, fmt.Errorf("deny-list line %d cannot be used here (a re: term may not use "+
				`\b, look-arounds, back references or inline flags)`, i+1)
		}
		if t != nil {
			s.deny = append(s.deny, t)
		}
	}
	return s, nil
}

// Load reads a settings file; anything unreadable is an error.
func Load(path string) (*Settings, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("the prompt check settings file cannot be read")
	}
	return Parse(data)
}

// lineBreak is what Python's str.splitlines splits on.
func lineBreak(r rune) bool {
	switch r {
	case '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
		return true
	}
	return false
}

func isUTF8(data []byte) bool { return utf8.Valid(data) }

// NamesSecret says whether a key's name is one the keyed rules act on.
func NamesSecret(name string) bool { return hasKeyWord(strings.Map(foldRune, name)) }
