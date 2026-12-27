// SPDX-License-Identifier: Apache-2.0

package promptegress

import (
	"fmt"
	"regexp"
	"strings"
)

// The rule's patterns are written as the Python reference writes them and translated here, because
// the two regular expression dialects differ:
//
//   - Python's \s is Unicode whitespace (vertical tab, no-break and ideographic space included);
//     Go's is five ASCII characters.
//   - Python's case-insensitive "i" also matches U+0130 and U+0131; Go's simple folding does not.
//   - \w and \d are ASCII in the screener's patterns (the reference rewrites them so) and Unicode
//     elsewhere.

// spaceSet is the members of Python's \s, for use inside a class.
const spaceSet = `\t-\r\x{1c}-\x{20}\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

const dottedI = `\x{130}\x{131}`

type dialect struct {
	insensitive  bool
	unicodeWords bool // \w and \d are Unicode (else ASCII)
}

// translate rewrites one pattern of the reference into Go's syntax. A construct whose meaning
// differs and cannot be rewritten is an error.
func translate(pattern string, d dialect) (string, error) {
	word, digit := `0-9A-Za-z_`, `0-9`
	if d.unicodeWords {
		word, digit = `\p{L}\p{N}_`, `\p{Nd}`
	}
	var out strings.Builder
	if d.insensitive {
		out.WriteString("(?i)")
	}
	inClass, classHasI := false, false
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if c == '\\' {
			if i+1 >= len(pattern) {
				return "", fmt.Errorf("a pattern ends in a backslash")
			}
			n := pattern[i+1]
			i++
			set, negated := "", false
			switch n {
			case 's', 'S':
				set, negated = spaceSet, n == 'S'
			case 'w', 'W':
				set, negated = word, n == 'W'
			case 'd', 'D':
				set, negated = digit, n == 'D'
			case 'b', 'B':
				if d.unicodeWords {
					return "", fmt.Errorf(`\b and \B mean another thing here than in Python`)
				}
				out.WriteByte('\\')
				out.WriteByte(n)
				continue
			case 'Z', 'u', 'U', 'N', 'p', 'P', 'C', 'Q':
				return "", fmt.Errorf(`\%c is not supported`, n)
			default:
				if n >= '0' && n <= '9' {
					return "", fmt.Errorf("back references and octal escapes are not supported")
				}
				out.WriteByte('\\')
				out.WriteByte(n)
				continue
			}
			// an ASCII word set also matches the dotted and dotless i, as in Python
			if d.insensitive && !d.unicodeWords && (n == 'w' || n == 'W') {
				set += dottedI
			}
			switch {
			case inClass && negated:
				return "", fmt.Errorf(`\%c inside a class is not supported`, n)
			case inClass:
				out.WriteString(set)
			case negated:
				out.WriteString("[^" + set + "]")
			default:
				out.WriteString("[" + set + "]")
			}
			continue
		}
		if inClass {
			switch {
			case c == ']':
				if classHasI && d.insensitive {
					out.WriteString(dottedI)
				}
				inClass = false
			case c == 'i' || c == 'I':
				classHasI = true
			case i+2 < len(pattern) && pattern[i+1] == '-' && pattern[i+2] != ']' &&
				(c <= 'i' && pattern[i+2] >= 'i' && c >= 'a' || c <= 'I' && pattern[i+2] >= 'I' && c >= 'A'):
				classHasI = true
			case c == '[' && i+1 < len(pattern) && (pattern[i+1] == ':' || pattern[i+1] == '.' || pattern[i+1] == '='):
				return "", fmt.Errorf("a [ inside a class followed by : . or = is not supported")
			case c == '[' || c == '-' && i+1 < len(pattern) && pattern[i+1] == ']':
				// a last "-" is a character; left bare, what is added after it would make a range
				out.WriteByte('\\')
			}
			out.WriteByte(c)
			continue
		}
		switch {
		case c == '[':
			inClass, classHasI = true, false
			out.WriteByte(c)
			if i+1 < len(pattern) && pattern[i+1] == '^' {
				out.WriteByte('^')
				i++
			}
			if i+1 < len(pattern) && pattern[i+1] == ']' {
				out.WriteString(`\]`)
				i++
			}
		case c == '(' && i+1 < len(pattern) && pattern[i+1] == '?':
			// (?: and (?P<name> are read alike; every other (? group (flags, look-arounds,
			// comments, conditions) is refused
			rest := pattern[i:]
			switch {
			case strings.HasPrefix(rest, "(?:"):
				out.WriteString("(?:")
				i += 2
			case strings.HasPrefix(rest, "(?P<"):
				end := strings.IndexByte(rest, '>')
				if end < 0 {
					return "", fmt.Errorf("a group name has no end")
				}
				out.WriteString(rest[:end+1])
				i += end
			default:
				return "", fmt.Errorf("only (?: and (?P<name> groups are supported")
			}
		case c == '$' && d.unicodeWords:
			// Python's also matches before a final newline
			out.WriteString(`(?:\n?\z)`)
		case c == '{' && i+1 < len(pattern) && pattern[i+1] == ',':
			return "", fmt.Errorf("a {,n} repeat is not supported")
		case d.insensitive && (c == 'i' || c == 'I'):
			out.WriteString("[i" + dottedI + "]")
		default:
			out.WriteByte(c)
		}
	}
	return out.String(), nil
}

func compile(pattern string, d dialect) (*regexp.Regexp, error) {
	p, err := translate(pattern, d)
	if err != nil {
		return nil, err
	}
	return regexp.Compile(p)
}

func must(pattern string, d dialect) *regexp.Regexp {
	re, err := compile(pattern, d)
	if err != nil {
		panic("promptegress: " + pattern + ": " + err.Error())
	}
	return re
}
