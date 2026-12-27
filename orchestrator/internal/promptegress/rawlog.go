// SPDX-License-Identifier: Apache-2.0

package promptegress

// The raw-log detector: plain counting of log-shaped lines.

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"
)

var uni = dialect{unicodeWords: true}

var (
	tsLine     = must(`\A\s*\[?\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}`, uni)
	syslogLine = must(`\A\s*(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+`, uni)
	jsonTime   = must(`"(?:@?timestamp|time|ts|datetime)"\s*:`, uni)
)

// kvDense is how many key=value pairs make a line log-shaped.
const kvDense = 4

func kvRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_' || r == '.' || r == '-'
}

// kvPairs counts key=value pairs (the key at most 41 characters, never preceded by a key
// character), up to kvDense.
func kvPairs(line string) int {
	n := 0
	for i := 0; i < len(line) && n < kvDense; {
		r, size := utf8.DecodeRuneInString(line[i:])
		if !kvRune(r) {
			i += size
			continue
		}
		start, chars := i, 0
		for i < len(line) {
			r, size = utf8.DecodeRuneInString(line[i:])
			if !kvRune(r) {
				break
			}
			i += size
			chars++
		}
		c := line[start]
		if chars > 41 || !(c == '_' || c|32 >= 'a' && c|32 <= 'z') || i >= len(line) || line[i] != '=' {
			continue
		}
		v := i + 1
		if v < len(line) && line[v] == '"' {
			if q := strings.IndexByte(line[v+1:], '"'); q >= 0 {
				n++
				i = v + q + 2
				continue
			}
		}
		end := v
		for end < len(line) {
			r, size = utf8.DecodeRuneInString(line[end:])
			if isSpace(r) {
				break
			}
			end += size
		}
		if end > v {
			n++
			i = end
		}
	}
	return n
}

func logShaped(line string) bool {
	if tsLine.MatchString(line) || syslogLine.MatchString(line) {
		return true
	}
	s := strings.TrimFunc(line, isSpace)
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") && jsonTime.MatchString(s) {
		return true
	}
	return kvPairs(line) >= kvDense
}

// rawLog is the number of log-shaped lines when they make the text a raw log, else 0.
func rawLog(ctx context.Context, text string, s *Settings) int {
	shaped, nonEmpty := 0, 0
	for n := 0; text != ""; n++ {
		if n%1024 == 0 && ctx.Err() != nil {
			return 0
		}
		line, rest, _ := strings.Cut(text, "\n")
		text = rest
		if strings.TrimFunc(line, isSpace) == "" {
			continue
		}
		nonEmpty++
		if logShaped(line) {
			shaped++
		}
	}
	if shaped > 0 && (shaped >= s.RawLogMaxLines ||
		nonEmpty >= s.RawLogShareMinLines && float64(shaped)/float64(nonEmpty) >= s.RawLogMaxShare) {
		return shaped
	}
	return 0
}
