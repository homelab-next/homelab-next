// SPDX-License-Identifier: Apache-2.0

package promptegress

// Values after "key=" that are code and not secrets: screen.py's code_values. A value is refused
// unless the WHOLE rest of it, to the end of its line, is one of these forms. A quoted value never
// is. When in doubt it is refused.

import (
	"strings"
	"unicode/utf8"
)

const (
	typeName = `(?:string|String|str|int|bytes|bool|None|null|nil|undefined|True|False)`
	typeList = typeName + `(?:[ \t]*\|[ \t]*` + typeName + `)*`
	dotName  = `[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*`
	// in capitals, as such names are in practice: "%qwerty%" is a password
	varName = `[A-Z_][A-Z0-9_]*`
)

var (
	// a) a bare annotation, without a default or with an empty one
	annotation = must(`\A(?:Optional\[`+typeList+`\]|`+typeList+`)(?:[ \t]*=[ \t]*(?:None|null|nil|undefined|""|''))?`, ascii)
	// b) an environment lookup with only the variable's name ($NAME is never a secret)
	lookup = must(`\A(?:os\.environ\[(?:"`+varName+`"|'`+varName+`')\]`+
		`|os\.(?:environ\.get|getenv)\((?:"`+varName+`"|'`+varName+`')\)`+
		`|process\.env\.`+varName+`|%`+varName+`%)`, ascii)
	// c) the key's own name, or a dotted path that ends in it
	dotted = must(`\A`+dotName, ascii)
	// d) a call with no argument, or only plain names
	callForm = must(`\A(?:await[ \t]+)?`+dotName+`\(([A-Za-z_., \t]*)\)`, ascii)
	plainArg = must(`\A[A-Za-z_]+(?:\.[A-Za-z_]+)*\z`, ascii)
	// a next line that goes on with the value
	goesOn = must(`\A\r?\n[ \t\r\n]*(?:\|\||\?\?|[+.?|\[(]|(?:or|and)(?:[^0-9A-Za-z_]|\z))`, ascii)
)

const (
	argMax = 24
	// how far back on its line the bracket a closer belongs to is looked for, in characters
	openedWithin = 512
)

// opened counts the brackets opened before the key on its line and not closed again.
func opened(s string, keyStart int) (paren, brace, square int) {
	from := keyStart
	for n := 0; n < openedWithin && from > 0; n++ {
		r, size := utf8.DecodeLastRuneInString(s[:from])
		if r == '\n' {
			break
		}
		from -= size
	}
	for _, c := range []byte(s[from:keyStart]) {
		switch c {
		case '(':
			paren++
		case '{':
			brace++
		case '[':
			square++
		case ')':
			paren = max(paren-1, 0)
		case '}':
			brace = max(brace-1, 0)
		case ']':
			square = max(square-1, 0)
		}
	}
	return paren, brace, square
}

func skipBlanks(s string, pos int) int {
	for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
		pos++
	}
	return pos
}

// lineEnds: nothing but blanks from pos to the line's end, and the next line does not go on.
func lineEnds(s string, pos int) bool {
	pos = skipBlanks(s, pos)
	if pos == len(s) {
		return true
	}
	rest := s[pos:]
	return (strings.HasPrefix(rest, "\n") || strings.HasPrefix(rest, "\r\n")) && !goesOn.MatchString(rest)
}

// valueEnds: the line ends, or a , ; ) } closes something that was opened before the key.
func valueEnds(s string, pos, keyStart int) bool {
	if lineEnds(s, pos) {
		return true
	}
	pos = skipBlanks(s, pos)
	if pos >= len(s) || strings.IndexByte(",;)}", s[pos]) < 0 {
		return false
	}
	c := s[pos]
	if (c == ',' || c == ';') && lineEnds(s, pos+1) {
		return true
	}
	paren, brace, square := opened(s, keyStart)
	switch c {
	case ',':
		return paren+brace+square > 0
	case ')':
		return paren > 0
	}
	return brace > 0
}

// plainArgs says whether a call's argument list is empty or plain names only.
func plainArgs(args string) bool {
	args = strings.Trim(args, " \t")
	if args == "" {
		return true
	}
	for _, a := range strings.Split(args, ",") {
		if a = strings.Trim(a, " \t"); len(a) > argMax || !plainArg.MatchString(a) {
			return false
		}
	}
	return true
}

// isCode says whether the unquoted value at s[from:] of key is code.
func isCode(s string, from int, key string, keyStart int) bool {
	if from > 0 && (s[from-1] == '"' || s[from-1] == '\'') {
		return false
	}
	rest := s[from:]
	ends := func(n int) bool { return valueEnds(s, from+n, keyStart) }
	for _, form := range []string{annotation.FindString(rest), lookup.FindString(rest)} {
		if form != "" && ends(len(form)) {
			return true
		}
	}
	if d := dotted.FindString(rest); d != "" && d[strings.LastIndexByte(d, '.')+1:] == key[strings.LastIndexByte(key, '.')+1:] &&
		ends(len(d)) {
		return true
	}
	m := callForm.FindStringSubmatch(rest)
	return m != nil && plainArgs(m[1]) && ends(len(m[0]))
}
