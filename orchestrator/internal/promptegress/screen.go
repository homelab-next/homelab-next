// SPDX-License-Identifier: Apache-2.0

package promptegress

// The screener's credential and deny-list rules (homelabnext/agent/screen.py, the types
// private-key, jwt, token, secret and denylist). The reference's look-arounds and back references
// are done by hand, so every pass stays linear in the length of the text.

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The types in priority order: where two rules find the same characters, the first keeps them.
const (
	tPrivateKey = iota
	tJWT
	tToken
	tSecret
	tDenylist
	nTypes
)

var typeNames = [nTypes]string{"private-key", "jwt", "token", "secret", "denylist"}

// hit is one found value: byte offsets into the text it was found in, and the value as compared
// with the allow list.
type hit struct {
	start, end int
	typ        int
	value      string
}

// scanText is one text with its case-folded copy for the cheap "can this rule match at all" tests.
type scanText struct {
	s, low string
}

func newScanText(s string) scanText {
	return scanText{s, strings.Map(foldRune, s)}
}

// foldRune maps every character the case-insensitive patterns read as an ASCII letter to it.
func foldRune(r rune) rune {
	switch r {
	case 0x130, 0x131:
		return 'i'
	case 0x17f:
		return 's'
	case 0x212a:
		return 'k'
	}
	if r >= 'A' && r <= 'Z' {
		return r + 32
	}
	return r
}

func (t scanText) has(folded ...string) bool {
	for _, f := range folded {
		if strings.Contains(t.low, f) {
			return true
		}
	}
	return false
}

var (
	ascii  = dialect{}
	asciiI = dialect{insensitive: true}
)

type regexRule struct {
	typ   int
	need  []string // at least one is in the folded text of any match
	re    *regexp.Regexp
	group int // 0: the whole match
	// keep says whether a value counts (nil: every one)
	keep func(value string) bool
}

var regexRules = []regexRule{
	{typ: tJWT, need: []string{"eyj"}, re: must(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`, ascii)},
	{typ: tToken, need: []string{"akia", "asia"}, re: must(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`, ascii)},
	{typ: tToken, need: []string{"gh", "github_pat_"}, re: must(`\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`, ascii)},
	{typ: tToken, need: []string{"xox"}, re: must(`\bxox[abposr]-[A-Za-z0-9-]{10,}`, ascii)},
	{typ: tToken, need: []string{"aiza"}, re: must(`\bAIza[0-9A-Za-z_-]{35}\b`, ascii)},
	{typ: tToken, need: []string{"glpat-"}, re: must(`\bglpat-[A-Za-z0-9_-]{20,}`, ascii)},
	{typ: tToken, need: []string{"npm_"}, re: must(`\bnpm_[A-Za-z0-9]{36}\b`, ascii)},
	{typ: tToken, need: []string{"hf_"}, re: must(`\bhf_[A-Za-z0-9]{30,}\b`, ascii)},
	{typ: tToken, need: []string{"_live_", "_test_"}, re: must(`\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}`, ascii)},
	{typ: tToken, need: []string{"sk-"}, re: must(`\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}`, ascii)},
	{typ: tToken, need: []string{"bearer"}, group: 1, re: must(`\bbearer\s+([A-Za-z0-9._~+/=-]{16,})`, asciiI)},
	{typ: tToken, need: []string{"authorization"}, group: 1, re: must(`\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?`+
		`(?:basic|bearer|token|apikey|api-key|key|negotiate|ntlm|aws4-hmac-sha256)\s+([A-Za-z0-9._~+/=:,-]{3,})`, asciiI)},
	{typ: tToken, need: []string{"authorization"}, group: 1,
		re: must(`\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?digest\s+([^\r\n]+)`, asciiI)},
	// Cookie: the character before the name is part of the match (the reference looks behind)
	{typ: tSecret, need: []string{"cookie"}, group: 1, keep: notPlaceholder, re: must(`(?:\A|\n|["'\s])`+
		`(?:set-)?cookie["']?[ \t]*:[ \t]*["']?([^\r\n"']*=[^\r\n"']*)`, asciiI)},
	{typ: tSecret, need: []string{"://"}, group: 1, re: must(`[a-z][a-z0-9+.-]{0,31}://[^\s:/@]*:([^\s@/]+)@`, asciiI)},
	{typ: tSecret, need: []string{"key=", "sig=", "signature="}, group: 1, keep: notPlaceholder,
		re: must(`[?&](?:key|sig|signature)=([^&#\s"'<>]{3,})`, asciiI)},
}

var (
	pkHeader = must(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`, ascii)
	pkEnd    = must(`-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`, ascii)

	notSecretKey = must(`(?:tokens|tokenizer|_?count|_?ttl|_?len|_?length|_?limit|_?max|_?min|_?size|timeout`+
		`|_?type|_?url|_?uri|_?path|_?file|_?dir|_?name|_?endpoint|_?expiry|_?expires(?:_at)?`+
		`|_?policy|_?rotation|_?days)\z`, asciiI)
	notSecretValue = must(`\A(?:true|false|null|none|nil|yes|no|on|off|required|optional|redacted|\*+`+
		`|\[REDACTED:[a-z-]+:[0-9]+\].*)\n?\z|\A(?:\$|\{|<|%\()`, asciiI)
)

func notPlaceholder(v string) bool { return !notSecretValue.MatchString(v) }

func keyed(key, value string) bool { return !notSecretKey.MatchString(key) && notPlaceholder(value) }

// keyWords is every spelling of the reference's key words that a key may simply contain.
var keyWords = []string{"password", "passwd", "pwd", "passphrase", "secret", "token", "apikey", "api_key",
	"api-key", "accesskey", "access_key", "access-key", "privatekey", "private_key", "private-key",
	"authkey", "auth_key", "auth-key", "credential", "sessionkey", "session_key", "session-key"}

// shortWords count only as a whole part of the key (DB_PASS, not bypass).
var shortWords = []string{"pass", "pw", "sessid", "sessionid", "session_id", "session-id", "cookie"}

func alnum(b byte) bool { return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' }

// hasKeyWord says whether a run of key characters, folded, names a secret.
func hasKeyWord(low string) bool {
	for _, w := range keyWords {
		if strings.Contains(low, w) {
			return true
		}
	}
	for _, w := range shortWords {
		for from := 0; ; {
			i := strings.Index(low[from:], w)
			if i < 0 {
				break
			}
			i += from
			end := i + len(w)
			if (i == 0 || !alnum(low[i-1])) && (end == len(low) || !alnum(low[end])) {
				return true
			}
			from = i + 1
		}
	}
	return false
}

func keyRune(r rune, dot bool) bool {
	return r == '_' || r == '-' || r == '.' && dot || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' ||
		r >= 'A' && r <= 'Z' || r == 0x130 || r == 0x131 || r == 0x17f || r == 0x212a
}

// nextRun is the first whole run of key characters that starts at or after pos (a run that began
// before pos does not count); ok is false when there is none.
func nextRun(s string, pos int, dot bool) (start, end int, ok bool) {
	i := pos
	if i > 0 && i < len(s) {
		if r, _ := utf8.DecodeLastRuneInString(s[:i]); keyRune(r, dot) {
			for i < len(s) {
				r, n := utf8.DecodeRuneInString(s[i:])
				if !keyRune(r, dot) {
					break
				}
				i += n
			}
		}
	}
	for i < len(s) {
		r, n := utf8.DecodeRuneInString(s[i:])
		if !keyRune(r, dot) {
			i += n
			continue
		}
		start = i
		for i < len(s) {
			r, n = utf8.DecodeRuneInString(s[i:])
			if !keyRune(r, dot) {
				break
			}
			i += n
		}
		return start, i, true
	}
	return 0, 0, false
}

var (
	// after a key: the separator up to the opening quote of a quoted value
	quotedPrefix = must(`\A(?:\\*["'])?\s*(?:[:=]|=>)\s*(\\*)(["'])`, asciiI)
	// after a key: the separator and an unquoted value
	bareValue = must(`\A["']?\s*(?:[:=]|=>)\s*["']?([^\s"',;)}\]]{3,})`, asciiI)
	flagBare  = must(`\A[ =]([^\s"']{3,})`, asciiI)
)

// quotedValue reads the value of at most 512 units that starts at s[i] and ends at the closing
// mark (the same run of backslashes and quote that opened it); ok is false without one.
func quotedValue(s string, i int, closing string, escapes bool) (end int, ok bool) {
	for units, j := 0, i; j < len(s) && units <= 512; units++ {
		if strings.HasPrefix(s[j:], closing) {
			return j, units > 0
		}
		c := s[j]
		switch {
		case c == '\r' || c == '\n':
			return 0, false
		case c == '\\' && escapes:
			if j+1 >= len(s) || s[j+1] == '\n' {
				return 0, false
			}
			_, n := utf8.DecodeRuneInString(s[j+1:])
			j += 1 + n
		default:
			_, n := utf8.DecodeRuneInString(s[j:])
			j += n
		}
	}
	return 0, false
}

// keyedRules are the reference's rules that start at a key: quoted and unquoted "key = value",
// and the "--key value" flags.
func keyedRules(ctx context.Context, t scanText, codeValues bool, add func(typ, start, end int)) {
	s := t.s
	// "key": "a quoted value", escaped quotes included
	eachKey(ctx, s, true, func(start, end int) int {
		m := quotedPrefix.FindStringSubmatchIndex(s[end:])
		if m == nil {
			return end
		}
		closing := s[end+m[2]:end+m[3]] + s[end+m[4]:end+m[5]]
		from := end + m[1]
		to, ok := quotedValue(s, from, closing, true)
		if !ok {
			return end
		}
		if keyed(s[start:end], s[from:to]) {
			add(tSecret, from, to)
		}
		return to + len(closing)
	})
	// key=value: searched again from the last key-like run of the value, which may be the next key
	eachKey(ctx, s, true, func(start, end int) int {
		m := bareValue.FindStringSubmatchIndex(s[end:])
		if m == nil {
			return end
		}
		from, to := end+m[2], end+m[3]
		if keyed(s[start:end], s[from:to]) && !(codeValues && (isCode(s, from, s[start:end], start) || isNoKey(s, from, s[start:end], start))) {
			add(tSecret, from, to)
		}
		return rescan(s, start, from, to, end+m[1])
	})
	// --password "a quoted value" and --password value: the run starts with the dashes
	for _, quoted := range []bool{true, false} {
		eachKey(ctx, s, false, func(start, end int) int {
			if s[start] != '-' {
				return end
			}
			key := strings.TrimPrefix(strings.TrimPrefix(s[start:end], "-"), "-")
			if key == "" || !hasKeyWord(strings.Map(foldRune, key)) {
				return end
			}
			if quoted {
				if end+1 >= len(s) || s[end] != ' ' && s[end] != '=' || s[end+1] != '"' && s[end+1] != '\'' {
					return end
				}
				to, ok := quotedValue(s, end+2, s[end+1:end+2], false)
				if !ok {
					return end
				}
				if keyed(key, s[end+2:to]) {
					add(tSecret, end+2, to)
				}
				return to + 1
			}
			m := flagBare.FindStringSubmatchIndex(s[end:])
			if m == nil {
				return end
			}
			from, to := end+m[2], end+m[3]
			if keyed(key, s[from:to]) && !(codeValues && namesOptions(s, from, start)) {
				add(tSecret, from, to)
			}
			return rescan(s, start, from, to, end+m[1])
		})
	}
}

// eachKey calls fn for every run of key characters that names a secret (every run that starts with
// a dash when dot is false; fn judges those), from the position the last call returned.
func eachKey(ctx context.Context, s string, dot bool, fn func(start, end int) int) {
	for pos, n := 0, 0; ; n++ {
		start, end, ok := nextRun(s, pos, dot)
		if !ok || n%1024 == 0 && ctx.Err() != nil {
			return
		}
		pos = end
		if dot && !hasKeyWord(strings.Map(foldRune, s[start:end])) {
			continue
		}
		pos = fn(start, end)
	}
}

// rescan is where to search on after an unquoted value [from, to) of the match that began at
// match and ended at matchEnd.
func rescan(s string, match, from, to, matchEnd int) int {
	end := to
	for end > from && strings.IndexByte(":=>\"'", s[end-1]) >= 0 {
		end--
	}
	start := end
	for start > from {
		c := s[start-1]
		if c != '.' && c != '_' && c != '-' && !(c >= '0' && c <= '9' || c|32 >= 'a' && c|32 <= 'z') {
			break
		}
		start--
	}
	if start < end {
		return max(start, match+1)
	}
	return matchEnd
}

var (
	prosePrefix = must(`(?:password|passphrase|passcode|pwd)\s+(?:is|was)\s*:?\s+["']?[^\s"',;)]`, asciiI)
	spaceRune   = must(`\A\s`, ascii)
	lowerWord   = must(`\A[a-z]+\z`, ascii)
)

func wordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c|32 >= 'a' && c|32 <= 'z'
}

// prose is "the password is X".
func prose(ctx context.Context, t scanText, add func(typ, start, end int)) {
	s := t.s
	if !t.has("password", "passphrase", "passcode", "pwd") {
		return
	}
	// the value ends before optional punctuation and then whitespace or the end of the text
	ends := func(j int) bool { return j == len(s) || spaceRune.MatchString(s[j:min(j+utf8.UTFMax, len(s))]) }
	for pos := 0; pos < len(s) && ctx.Err() == nil; {
		m := prosePrefix.FindStringIndex(s[pos:])
		if m == nil {
			return
		}
		at, stop := pos+m[0], pos+m[1]
		pos = at + 1
		if at > 0 && wordByte(s[at-1]) {
			continue
		}
		_, n := utf8.DecodeLastRuneInString(s[:stop])
		starts := []int{stop - n}
		// the reference backtracks: a ":" with whitespace before it may itself be the value
		if c := strings.LastIndexByte(s[at:stop-n], ':'); c >= 0 && spaceBefore(s[:at+c]) {
			starts = append(starts, at+c)
		}
		for _, from := range starts {
			j, ok := proseEnd(s, from, ends)
			if !ok {
				continue
			}
			if v := s[from:j]; notPlaceholder(v) && !lowerWord.MatchString(v) {
				add(tSecret, from, j)
			}
			pos = j
			break
		}
	}
}

func spaceBefore(s string) bool {
	r, n := utf8.DecodeLastRuneInString(s)
	return n > 0 && spaceRune.MatchString(string(r))
}

// proseEnd is where the shortest value starting at from ends.
func proseEnd(s string, from int, ends func(int) bool) (int, bool) {
	_, first := utf8.DecodeRuneInString(s[from:])
	for j := from + first; ; {
		if ends(j) || strings.IndexByte(`"'.,;)`, s[j]) >= 0 && ends(j+1) {
			return j, true
		}
		r, n := utf8.DecodeRuneInString(s[j:])
		if strings.ContainsRune(`"',;)`, r) || spaceRune.MatchString(s[j:j+n]) {
			return 0, false
		}
		j += n
	}
}

// ------------------------------------------------------------------ the deny list
type denyTerm struct {
	re *regexp.Regexp
	// plain terms may not follow a letter or digit, nor run on into one
	plain, endsInDigit bool
}

func isWordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }

// compileTerm reads one deny-list line (shapes.compile_denylist). nil: a comment or blank.
func compileTerm(line string) (*denyTerm, error) {
	line = strings.TrimFunc(line, isSpace)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil, nil
	}
	if rx, ok := strings.CutPrefix(line, "re:"); ok {
		re, err := compile(rx, dialect{insensitive: true, unicodeWords: true})
		if err != nil {
			return nil, err
		}
		return &denyTerm{re: re}, nil
	}
	var parts []string
	for _, part := range strings.FieldsFunc(line, isSpace) {
		var words []string
		for _, w := range strings.FieldsFunc(part, func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
			words = append(words, regexp.QuoteMeta(w))
		}
		if len(words) > 0 {
			parts = append(parts, strings.Join(words, `[-_.]*`))
		}
	}
	if len(parts) == 0 {
		return nil, errNoLetters
	}
	re, err := compile(strings.Join(parts, `\s+`), dialect{insensitive: true})
	if err != nil {
		return nil, err
	}
	last, _ := utf8.DecodeLastRuneInString(line)
	return &denyTerm{re: re, plain: true, endsInDigit: unicode.IsDigit(last)}, nil
}

func (d *denyTerm) find(ctx context.Context, s string, add func(typ, start, end int)) {
	for pos, n := 0, 0; pos <= len(s); n++ {
		m := d.re.FindStringIndex(s[pos:])
		if m == nil || n%1024 == 0 && ctx.Err() != nil {
			return
		}
		start, end := pos+m[0], pos+m[1]
		ok := end > start
		if ok && d.plain {
			if r, _ := utf8.DecodeLastRuneInString(s[:start]); start > 0 && isWordRune(r) {
				ok = false
			}
			if r, _ := utf8.DecodeRuneInString(s[end:]); end < len(s) && isWordRune(r) &&
				(d.endsInDigit || !unicode.IsDigit(r)) {
				ok = false
			}
		}
		if ok {
			add(tDenylist, start, end)
			pos = end
			continue
		}
		if start >= len(s) {
			return
		}
		_, size := utf8.DecodeRuneInString(s[start:])
		pos = start + size
	}
}

// ------------------------------------------------------------------ one pass, then the union
func isSpace(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f }

var ownLabel = must(`\[REDACTED:(?:private-key|jwt|token|secret|denylist|card|email|national-id|ip|phone):[1-9][0-9]{0,5}\]`, ascii)

// screenPass is every rule over one text: non-overlapping hits by position.
// codeValues is screen.py's code_values: the check's own passes turn it on.
func screenPass(ctx context.Context, text string, deny []*denyTerm, codeValues bool) []hit {
	t := newScanText(text)
	var found []hit
	add := func(typ, start, end int) {
		if end <= start {
			return
		}
		v := text[start:end]
		if typ == tDenylist {
			// the reference compares the case-folded term; only an ASCII one folds the same here
			if low := strings.ToLower(v); len(low) == len(v) && utf8.RuneCountInString(v) == len(v) {
				v = low
			}
		}
		found = append(found, hit{start, end, typ, v})
	}
	if t.has("private key") {
		for pos := 0; pos < len(text); {
			m := pkHeader.FindStringIndex(text[pos:])
			if m == nil {
				break
			}
			end := len(text)
			if e := pkEnd.FindStringIndex(text[pos+m[1]:]); e != nil {
				end = pos + m[1] + e[1]
			}
			add(tPrivateKey, pos+m[0], end)
			pos = end
		}
	}
	for _, r := range regexRules {
		if ctx.Err() != nil {
			return nil
		}
		if !t.has(r.need...) {
			continue
		}
		for _, m := range r.re.FindAllStringSubmatchIndex(text, -1) {
			start, end := m[2*r.group], m[2*r.group+1]
			if r.keep == nil || r.keep(text[start:end]) {
				add(r.typ, start, end)
			}
		}
	}
	keyedRules(ctx, t, codeValues, add)
	prose(ctx, t, add)
	for _, d := range deny {
		d.find(ctx, text, add)
	}
	var labels [][]int
	if t.has("[redacted:") {
		labels = ownLabel.FindAllStringIndex(text, -1)
	}
	return resolve(found, labels)
}

type interval struct{ start, end int }

// resolve gives every character to the first type that found it (the reference's priority order);
// the parts of a later hit that nothing covers stay a hit of their own. labels are taken first and
// are no hits.
func resolve(found []hit, labels [][]int) []hit {
	covered := make([]interval, 0, len(labels))
	for _, l := range labels {
		covered = append(covered, interval{l[0], l[1]})
	}
	slices.SortStableFunc(found, func(a, b hit) int {
		if a.typ != b.typ {
			return a.typ - b.typ
		}
		if a.start != b.start {
			return a.start - b.start
		}
		return b.end - a.end
	})
	var out []hit
	for i := 0; i < len(found); {
		j := i
		for j < len(found) && found[j].typ == found[i].typ {
			j++
		}
		k, taken := 0, 0
		next := make([]interval, 0, len(covered)+j-i)
		for _, h := range found[i:j] {
			pos := max(h.start, taken) // an earlier hit of this type holds what is before
			for k < len(covered) && covered[k].end <= pos {
				next = append(next, covered[k])
				k++
			}
			for n := k; pos < h.end; {
				if n < len(covered) && covered[n].start < h.end {
					if covered[n].start > pos {
						out = append(out, hit{pos, covered[n].start, h.typ, h.value})
						next = append(next, interval{pos, covered[n].start})
					}
					pos = max(pos, covered[n].end)
					n++
					continue
				}
				out = append(out, hit{pos, h.end, h.typ, h.value})
				next = append(next, interval{pos, h.end})
				pos = h.end
			}
			taken = max(taken, h.end)
		}
		next = append(next, covered[k:]...)
		slices.SortFunc(next, func(a, b interval) int { return a.start - b.start })
		covered = next
		i = j
	}
	slices.SortFunc(out, func(a, b hit) int { return a.start - b.start })
	return out
}
