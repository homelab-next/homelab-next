// SPDX-License-Identifier: Apache-2.0

package trace

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fuzzseed"
)

// FuzzTraceparent (ADR-0047, ADR-0048 decision 1). The property, in words: A VALUE IS ACCEPTED
// EXACTLY WHEN THE SHARED VECTORS' REFERENCE GRAMMAR ACCEPTS IT, AND WHAT IS ACCEPTED PRINTS
// BACK IDENTICALLY. anyCase is the deliberately wrong reference (it takes upper-case hex), and
// TestFuzzTraceparentPropertyCanFail proves the property fails against it.

type reference func(value string) bool

func grammarOf(tb testing.TB, flags string) reference {
	vectors := readVectors[contextVectors](tb, traceContextVectors)
	grammar := regexp.MustCompile(flags + "^(?:" + vectors.Grammar + ")$")
	return func(value string) bool {
		if !grammar.MatchString(value) {
			return false
		}
		parts := strings.Split(value, "-")
		return !slices.Contains(vectors.RefusedIDs, parts[1]) && !slices.Contains(vectors.RefusedIDs, parts[2])
	}
}

func traceparentProperty(accepts reference, value string) error {
	got, err := ParseTraceparent(value)
	if (err == nil) != accepts(value) {
		return fmt.Errorf("%q: error %v, the grammar says %t", value, err, accepts(value))
	}
	if err != nil {
		var refusal *Error
		if !errors.As(err, &refusal) || got != (Traceparent{}) {
			return fmt.Errorf("%q: refused with %v and %+v", value, err, got)
		}
		return nil
	}
	if made, err := MakeTraceparent(got.TraceID, got.SpanID, got.Flags); err != nil || made != value {
		return fmt.Errorf("%q prints back as %q, %v", value, made, err)
	}
	return nil
}

func traceparentSeeds(tb testing.TB) []string {
	var seeds []string
	for _, v := range readVectors[contextVectors](tb, traceContextVectors).Vectors {
		seeds = append(seeds, v.Value)
	}
	return seeds
}

func FuzzTraceparent(f *testing.F) {
	for _, s := range traceparentSeeds(f) {
		f.Add(s)
	}
	right := grammarOf(f, "")
	f.Fuzz(func(t *testing.T, value string) {
		if err := traceparentProperty(right, value); err != nil {
			t.Fatal(err)
		}
	})
}

func TestFuzzTraceparentPropertyCanFail(t *testing.T) {
	seeds := slices.Clone(fuzzseed.Corpus(t, "FuzzTraceparent"))
	for _, s := range traceparentSeeds(t) {
		seeds = append(seeds, []any{s})
	}
	with := func(r reference) func([]any) error {
		return func(a []any) error { return traceparentProperty(r, a[0].(string)) }
	}
	fuzzseed.HoldsAndCanFail(t, seeds, with(grammarOf(t, "")), with(grammarOf(t, "(?i)")))
}

// FuzzRunToken (ADR-0047, ADR-0048 decision 1). The property, in words: A TOKEN THAT VERIFIES
// IS, BYTE FOR BYTE, THE ONE ITS CLAIMS ARE WRITTEN AS, AND NO TOKEN WITH A BYTE CHANGED
// VERIFIES. With signed set, the input is a claims text that gets a right MAC, so the search
// reaches past the MAC; otherwise it is the whole token. laxMAC is the deliberately wrong
// verifier (it takes any base64url spelling of the MAC's bytes), and
// TestFuzzRunTokenPropertyCanFail proves the property fails for it.

type verifier func(token string, v Verification) (Claims, error)

// accepting is the verification that the token's own claims would pass, so
// that the search is not stopped by not guessing a trace id.
func accepting(keys map[string]Key, verify verifier, token string) (Claims, Verification, error) {
	check := Verification{Keys: keys}
	peek, err := read(token, keys)
	if err == nil {
		check.Audience, check.TraceID, check.Now = peek.Audience, peek.TraceID, time.Unix(peek.IssuedAt, 0)
		check.KeyAlias = peek.KeyAlias
	}
	if check.KeyAlias == "" {
		check.Profile = peek.Profile
		if check.Profile == "" {
			check.Profile = "profile:none"
		}
	}
	claims, err := verify(token, check)
	return claims, check, err
}

func runTokenProperty(keys map[string]Key, verify verifier, data string, signed bool, at uint, to byte) error {
	text := data
	if signed {
		text = signedBody(keys["test-1"], data)
	}
	claims, check, err := accepting(keys, verify, text)
	if err != nil {
		var refusal *Error
		if !errors.As(err, &refusal) || claims.RunID != "" {
			return fmt.Errorf("refused with %v, and claims %t", err, claims.RunID != "")
		}
		return nil
	}
	again := signedBody(keys[claims.KeyID], string(claims.canonical()))
	if again != text {
		return fmt.Errorf("%q verifies and its claims are written as %q", text, again)
	}
	changed := []byte(text)
	i := int(at % uint(len(changed)))
	if changed[i] == to {
		return nil
	}
	changed[i] = to
	if _, err := verify(string(changed), check); err == nil {
		return fmt.Errorf("byte %d changed to %q and the token still verifies", i, to)
	}
	return nil
}

type tokenSeed struct {
	data   string
	signed bool
	at     uint
	to     byte
}

func runTokenSeeds(tb testing.TB) []tokenSeed {
	vectors := readVectors[tokenVectors](tb, runTokenVectors)
	var seeds []tokenSeed
	for i, v := range vectors.Verify {
		token := v.token(tb)
		seeds = append(seeds, tokenSeed{token, false, uint(i * 37), 'A'}, tokenSeed{v.Claims, true, uint(i), '.'})
		if v.Expect.OK {
			// Another spelling of the MAC's last character, the same bytes to a lax reader: 32
			// bytes leave two bits of it unused, so the next character in ASCII spells them too.
			seeds = append(seeds, tokenSeed{token, false, uint(len(token) - 1), token[len(token)-1] + 1})
		}
	}
	return seeds
}

func FuzzRunToken(f *testing.F) {
	for _, s := range runTokenSeeds(f) {
		f.Add(s.data, s.signed, s.at, s.to)
	}
	keys := testKeys(f, readVectors[tokenVectors](f, runTokenVectors))
	f.Fuzz(func(t *testing.T, data string, signed bool, at uint, to byte) {
		if err := runTokenProperty(keys, VerifyRunToken, data, signed, at, to); err != nil {
			t.Fatal(err)
		}
	})
}

func laxMAC(keys map[string]Key) verifier {
	return func(token string, v Verification) (Claims, error) {
		if dot := strings.LastIndexByte(token, '.'); dot >= 0 {
			if mac, err := base64.RawURLEncoding.DecodeString(token[dot+1:]); err == nil {
				token = token[:dot+1] + base64.RawURLEncoding.EncodeToString(mac)
			}
		}
		return VerifyRunToken(token, v)
	}
}

func TestFuzzRunTokenPropertyCanFail(t *testing.T) {
	seeds := slices.Clone(fuzzseed.Corpus(t, "FuzzRunToken"))
	for _, s := range runTokenSeeds(t) {
		seeds = append(seeds, []any{s.data, s.signed, s.at, s.to})
	}
	keys := testKeys(t, readVectors[tokenVectors](t, runTokenVectors))
	with := func(verify verifier) func([]any) error {
		return func(a []any) error {
			return runTokenProperty(keys, verify, a[0].(string), a[1].(bool), a[2].(uint), a[3].(byte))
		}
	}
	fuzzseed.HoldsAndCanFail(t, seeds, with(VerifyRunToken), with(laxMAC(keys)))
}
