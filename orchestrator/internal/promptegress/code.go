// SPDX-License-Identifier: Apache-2.0

package promptegress

// Values after "key=" that are code and not secrets: screen.py's code_values, the same closed list.
// A quoted value never counts as code.

import (
	"strings"
)

const typeName = `(?:string|String|str|int|bytes|bool|None|null|nil|undefined|True|False)`

var (
	annotation = must(`\A(?:Optional\[[\w., |]*(?:\[[\w., |]*\])?\]|`+typeName+`)(?:[ \t]*\|[ \t]*`+typeName+`)*`, ascii)
	// what ends an annotation
	annotationEnd = must(`\A[ \t]*(?:[,)\]}=]|\r?\n|\r?\z)`, ascii)
	assignment    = must(`\A[ \t]*=`, ascii)
	expression    = must(`\A(?:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*[(\[]|process\.env\.[A-Za-z_]\w*|os\.environ(?:[^\w-]|\z)`+
		`|%[A-Za-z_]\w*%(?:[^\w%]|\z))`, ascii)
	dotted          = must(`\A(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*`, ascii)
	assignedLiteral = must(`=[ \t]*(?:"[^"\r\n]|'[^'\r\n])`, ascii)
	upperName       = must(`\A[A-Z_][A-Z0-9_]*\z`, ascii)
)

// codeLine is how many characters of an expression's line are looked at for a literal.
const codeLine = 512

// holdsLiteral says whether a quoted literal is being assigned, or one has a digit and is no
// variable's name.
func holdsLiteral(rest string) bool {
	if assignedLiteral.MatchString(rest) {
		return true
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] != '"' && rest[i] != '\'' {
			continue
		}
		n := strings.IndexAny(rest[i+1:], string(rest[i])+"\r\n")
		if n < 0 || rest[i+1+n] != rest[i] {
			continue
		}
		if lit := rest[i+1 : i+1+n]; strings.ContainsAny(lit, "0123456789") && !upperName.MatchString(lit) {
			return true
		}
		i += n + 1
	}
	return false
}

// firstRunes is s cut to n characters.
func firstRunes(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

// isCode says whether the unquoted value at s[from:] of key is code.
func isCode(s string, from int, value, key string, depth int) bool {
	if from > 0 && (s[from-1] == '"' || s[from-1] == '\'') {
		return false
	}
	if a := annotation.FindStringIndex(s[from:]); a != nil {
		if at := from + a[1]; annotationEnd.MatchString(s[at:]) {
			d := assignment.FindStringIndex(s[at:])
			if d == nil || strings.HasPrefix(s[at+d[1]:], "=") { // no default, or "=="
				return true
			}
			pos := len(s) - len(strings.TrimLeft(s[at+d[1]:], " \t"))
			if rest := s[pos:]; rest == "" || rest[0] == '\r' || rest[0] == '\n' ||
				strings.HasPrefix(rest, `""`) || strings.HasPrefix(rest, "''") {
				return true
			}
			// "password: str = x": x is judged as the key's value
			return depth == 0 && isCode(s, pos, dotted.FindString(s[pos:]), key, 1)
		}
	}
	name := key[strings.LastIndexByte(key, '.')+1:]
	same := value != "" && dotted.FindString(value) == value && value[strings.LastIndexByte(value, '.')+1:] == name
	if !same && !expression.MatchString(s[from:]) {
		return false
	}
	rest, _, _ := strings.Cut(firstRunes(s[from:], codeLine), "\n")
	return !holdsLiteral(rest)
}
