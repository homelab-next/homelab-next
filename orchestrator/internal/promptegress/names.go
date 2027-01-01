// SPDX-License-Identifier: Apache-2.0

package promptegress

// Names and sentences whose colon is no "key: value": screen.py's _is_no_key, on with code_values
// as well. Each form is closed: what is not listed is refused, and so is a form that ends in
// anything but punctuation and then a blank or the end.

import (
	"strings"
	"unicode/utf8"
)

const (
	formEnd = "[.,;:!?)\\]}\"'`]*(?:[ \\t\\r\\n]|\\z)"
	// the key of one cloud secret store's permissions
	storeKey = "secretsmanager"
	aWord    = `[A-Za-z]+(?:['-][A-Za-z]+)*`
)

var (
	// a) Class::method: a class named after what it does, a method without a digit
	className  = must(`\A(?:[\w.-]*[._-])?[A-Z][A-Za-z]*[a-z][A-Z][a-z]+(?:er|or)\z`, ascii)
	methodName = must(`\A:[a-z][A-Za-z]{0,63}(?:\(\))?`+formEnd, ascii)
	// b) the store's permissions, each by its full name
	storeAction = must(`\A(?:BatchGetSecretValue|CancelRotateSecret|CreateSecret|DeleteResourcePolicy|DeleteSecret`+
		`|DescribeSecret|GetRandomPassword|GetResourcePolicy|GetSecretValue|ListSecretVersionIds`+
		`|ListSecrets|PutResourcePolicy|PutSecretValue|RemoveRegionsFromReplication`+
		`|ReplicateSecretToRegions|RestoreSecret|RotateSecret|StopReplicationToReplica|TagResource`+
		`|UntagResource|UpdateSecret|UpdateSecretVersionStage|ValidateResourcePolicy)`+formEnd, ascii)
	// c) ATT&CK's own names: the words before "Credentials", and the sub-techniques
	unsecured    = must(`(?:^|[^\w-])Unsecured \z`, ascii)
	unsecuredSub = must(`\A(?:Credentials [Ii]n (?:Files|Registry)|(?:Bash|Shell) History|Private Keys`+
		`|Cloud Instance Metadata API|Group Policy Preferences|Container API|Chat Messages)`+formEnd, ascii)
	forgeWeb    = must(`(?:^|[^\w-])Forge Web \z`, ascii)
	forgeWebSub = must(`\A(?:Web Cookies|SAML Tokens)`+formEnd, ascii)
	// ... and the same names in small letters, in brackets behind the technique's own number
	unsecuredNo    = must(`(?:^|[^\w-])T1552(?:\.[0-9]{3})? \(unsecured \z`, ascii)
	unsecuredSmall = must(`\A(?:credentials in (?:files|registry)|(?:bash|shell) history|private keys`+
		`|cloud instance metadata api|group policy preferences|container api|chat messages)\)`+formEnd, ascii)
	forgeWebNo    = must(`(?:^|[^\w-])T1606(?:\.[0-9]{3})? \(forge web \z`, ascii)
	forgeWebSmall = must(`\A(?:web cookies|saml tokens)\)`+formEnd, ascii)
	// e) the word behind a list of options: "running with -N, -R, -pw flags"
	optionsBefore = must(`(?:^|[^\w-])(?:--?[A-Za-z][\w-]*, ){2}(?:(?:and|or) )?\z`, ascii)
	optionsWord   = must(`\A(?:flags|options|switches|parameters|arguments)`+formEnd, ascii)
	// d) six plain words after "stolen credentials: "
	wordBefore = must(`[A-Za-z][A-Za-z'-]*,? \z`, ascii)
	sentence   = must(`\A((?:`+aWord+`,? ){5}`+aWord+`)`+formEnd, ascii)
	aboutSign  = must(`pass|pwd|secret|token|credential|cookie|log-?[io]n|sign-?[io]n|user|admin|root|\bpin\b`, ascii)
	mixedWord  = must(`[A-Za-z][0-9]|[0-9][A-Za-z]`, ascii)
	shortName  = must(`\A[(\["']*(?:[A-Z]{1,4}[0-9]{1,4}|[0-9]{1,4}(?:[A-Z]{1,2}|st|nd|rd|th))(?:'s)?[.,;:!?)\]"']*\z`, ascii)

	plurals       = setOf("credentials passwords secrets")
	sentenceStart = setOf("attackers hackers criminals adversaries intruders researchers victims infostealers malware " +
		"phishing iam how why what when inside")
	smallWords = setOf("a an and are as at by for from in into is of on or that the their this to was were with " +
		"how why what when inside")
)

// how much before the key and of the rest of the line is read, in characters
const (
	lineBefore = 64
	lineRest   = 512
)

func setOf(words string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(words) {
		out[w] = true
	}
	return out
}

// beforeKey is the line before the key, at most lineBefore characters of it.
func beforeKey(s string, keyStart int) string {
	from := keyStart
	for n := 0; from > 0 && n < lineBefore; n++ {
		_, size := utf8.DecodeLastRuneInString(s[:from])
		if s[from-size] == '\n' {
			break
		}
		from -= size
	}
	return s[from:keyStart]
}

// restOfLine is the line from pos on, at most lineRest characters of it.
func restOfLine(s string, pos int) string {
	to := pos
	for n := 0; to < len(s) && s[to] != '\n' && n < lineRest; n++ {
		_, size := utf8.DecodeRuneInString(s[to:])
		to += size
	}
	return s[pos:to]
}

// namesOptions says whether the option at s[start:] ends a list of options and s[from:] is the word for them.
func namesOptions(s string, from, start int) bool {
	return optionsWord.MatchString(s[from:]) && optionsBefore.MatchString(beforeKey(s, start))
}

// isNoKey says whether the colon before s[from:] belongs to a name or a sentence, not to key.
func isNoKey(s string, from int, key string, keyStart int) bool {
	keyEnd := keyStart + len(key)
	if from == keyEnd+1 && s[keyEnd] == ':' {
		if key == storeKey {
			return storeAction.MatchString(s[from:])
		}
		return className.MatchString(key) && methodName.MatchString(s[from:])
	}
	if s[keyEnd:from] != ": " {
		return false
	}
	before := beforeKey(s, keyStart)
	if key == "Credentials" && (unsecured.MatchString(before) && unsecuredSub.MatchString(s[from:]) ||
		forgeWeb.MatchString(before) && forgeWebSub.MatchString(s[from:])) {
		return true
	}
	if key == "credentials" && (unsecuredNo.MatchString(before) && unsecuredSmall.MatchString(s[from:]) ||
		forgeWebNo.MatchString(before) && forgeWebSmall.MatchString(s[from:])) {
		return true
	}
	if !plurals[strings.ToLower(key)] || !wordBefore.MatchString(before) {
		return false
	}
	m := sentence.FindStringSubmatch(s[from:])
	if m == nil {
		return false
	}
	six := strings.ToLower(m[1])
	if aboutSign.MatchString(six) {
		return false
	}
	words := strings.FieldsFunc(six, func(r rune) bool { return r == ' ' || r == ',' })
	small := false
	for _, w := range words {
		small = small || smallWords[w]
	}
	if !small || !sentenceStart[words[0]] {
		return false
	}
	for _, w := range strings.Split(restOfLine(s, from), " ") {
		if mixedWord.MatchString(w) && !shortName.MatchString(w) {
			return false
		}
	}
	return true
}
