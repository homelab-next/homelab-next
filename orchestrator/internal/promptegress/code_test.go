// SPDX-License-Identifier: Apache-2.0

package promptegress

import (
	"context"
	"math/rand/v2"
	"os"
	"regexp"
	"strconv"
	"testing"
)

// The forms a password made of these characters can take (no quote, no space), written again here
// so the rule is not its own judge. $NAME is not listed: the strict rule passes it already.
func formOf(key string) *regexp.Regexp {
	typ := `(?:string|String|str|int|bytes|bool|None|null|nil|undefined|True|False)`
	id := `[A-Za-z_]\w*`
	env := `[A-Z_][A-Z0-9_]*`
	arg := `[A-Za-z_]+(?:\.[A-Za-z_]+)*`
	return regexp.MustCompile(`\A(?:` + typ + `|Optional\[` + typ + `\]|process\.env\.` + env + `|%` + env + `%` +
		`|(?:` + id + `\.)*` + key + `|` + id + `(?:\.` + id + `)*\((?:` + arg + `(?:,` + arg + `)*)?\))[;,]?\z`)
}

// For random passwords the narrowed rule refuses whenever the strict one does, unless the value is
// exactly one of the forms. PROPERTY_CASES sets the number of passwords.
func TestCodeValuesPassNoPassword(t *testing.T) {
	n := 20000
	if v, err := strconv.Atoi(os.Getenv("PROPERTY_CASES")); err == nil {
		n = v
	}
	const chars = "abcdefghijklmnopqrstuvwxyz" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "0123456789" + "()[]{}%$!.,;:_-"
	pieces := []string{"(", ")", "[", "]", ".", ",", ";", "%", "$", "password", "Password", "self", "str", "None", "process", "env", "get", "x", "1"}
	rng := rand.New(rand.NewPCG(1, 2))
	strict, exempt := 0, 0
	for i := range n {
		var pw []byte
		// half plain noise, half made of the pieces code is made of
		for want := 8 + rng.IntN(33); len(pw) < want; {
			if i%2 == 0 {
				pw = append(pw, chars[rng.IntN(len(chars))])
			} else {
				pw = append(pw, pieces[rng.IntN(len(pieces))]...)
			}
		}
		pw = pw[:min(len(pw), 40)]
		for _, f := range [][3]string{{"password", "=", ""}, {"PASSWORD", ": ", ""}, {"Password", "=", ";"}} {
			text := f[0] + f[1] + string(pw) + f[2]
			secrets := func(codeValues bool) (k int) {
				for _, h := range screenPass(context.Background(), text, nil, codeValues) {
					if h.typ == tSecret {
						k++
					}
				}
				return k
			}
			was := secrets(false)
			if was == 0 {
				continue
			}
			strict++
			if secrets(true) < was {
				exempt++
				if !formOf(f[0]).MatchString(string(pw)) {
					t.Fatalf("passed, and no form: %q", text)
				}
			}
		}
	}
	t.Logf("%d passwords, %d texts the strict rule refuses, %d of them a form and passed", n, strict, exempt)
}
