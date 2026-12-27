// SPDX-License-Identifier: Apache-2.0

package trace

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fuzzseed"
)

const (
	aTraceID = "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb"
	aKeyText = "TEST ONLY a key of this package's own tests"
)

var aNow = time.Unix(1_767_323_045, 0)

func aKey(t *testing.T) Key {
	t.Helper()
	key, err := NewKey([]byte(aKeyText))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func aClaims() Claims {
	return Claims{
		Audience: AudienceGateway, KeyID: "k1", TraceID: aTraceID, RunID: "run-1",
		Profile: "profile:example", KeyAlias: "agent-example",
		Budgets: Budgets{MaxInputTokens: 1, MaxOutputTokens: 1, MaxRuntimeS: 1, MaxToolCalls: 1},
	}
}

func codeOf(err error) Code {
	var refusal *Error
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	return ""
}

// signedBody is a token over any claims text, with a right MAC.
func signedBody(key Key, body string) string {
	signed := Prefix + "." + base64.RawURLEncoding.EncodeToString([]byte(body))
	return signed + "." + sign(key, signed)
}

func TestNewIDs(t *testing.T) {
	source := bytes.NewReader(append(make([]byte, 16), bytes.Repeat([]byte{0xab}, 24)...))
	trace, err := NewTraceID(source)
	if trace != "" || codeOf(err) != CodeBadRandom {
		t.Fatalf("%q, %v: an all-zero draw is refused", trace, err)
	}
	trace, err = NewTraceID(source)
	if err != nil || trace != strings.Repeat("ab", 16) {
		t.Fatalf("%q, %v", trace, err)
	}
	span, err := NewSpanID(source)
	if err != nil || span != strings.Repeat("ab", 8) {
		t.Fatalf("%q, %v", span, err)
	}
	if _, err := NewSpanID(source); !errors.Is(err, io.EOF) {
		t.Errorf("an empty source: %v", err)
	}
}

func TestTraceparentRefusals(t *testing.T) {
	span, zero := "00f067aa0ba902b7", strings.Repeat("0", 32)
	for _, c := range []struct {
		value string
		want  Code
	}{
		{"01-" + zero + "-" + span + "-01", CodeUnknownVer},
		{"00-" + zero + "-" + strings.Repeat("0", 16) + "-01", CodeZeroTraceID},
		{"01-" + aTraceID + "-" + span + "-01-more", CodeMalformed},
		{"01-" + aTraceID[1:] + "--" + span + "-01", CodeMalformed},
	} {
		if _, err := ParseTraceparent(c.value); codeOf(err) != c.want {
			t.Errorf("%q: %v, want %q", c.value, err, c.want)
		}
	}
	for _, c := range []struct {
		trace, span string
		want        Code
	}{
		{"short", span, CodeMalformed},
		{aTraceID, "00F067AA0BA902B7", CodeMalformed},
		{zero, span, CodeZeroTraceID},
		{aTraceID, strings.Repeat("0", 16), CodeZeroSpanID},
	} {
		if value, err := MakeTraceparent(c.trace, c.span, 1); value != "" || codeOf(err) != c.want {
			t.Errorf("%q %q: %q, %v", c.trace, c.span, value, err)
		}
	}
}

// What a float would round or a lax reader would take, and the vectors do not hold.
func TestClaimsBeyondTheVectors(t *testing.T) {
	key := aKey(t)
	token, err := MintRunToken(key, aClaims(), aNow, aNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	good := string(raw)
	cost := func(text string) string {
		return strings.Replace(good, `"budgets":{`, `"budgets":{"max_cost_usd":`+text+`,`, 1)
	}
	check := Verification{
		Keys: map[string]Key{"k1": key}, Audience: AudienceGateway, Now: aNow,
		TraceID: aTraceID, KeyAlias: "agent-example",
	}
	for name, c := range map[string]struct {
		body string
		want Code
	}{
		"as minted":                    {good, ""},
		"cost a double reads as 1e9":   {cost("1000000000.00000001"), CodeNotCanonical},
		"cost with a huge exponent":    {cost("1e999999999"), CodeBadClaims},
		"cost too small for a double":  {cost("1e-999999999"), CodeNotCanonical},
		"cost below zero":              {cost("-1"), CodeBadClaims},
		"cost minus zero":              {cost("-0"), CodeNotCanonical},
		"cost with a capital E":        {cost("1E2"), CodeNotCanonical},
		"cost as text":                 {cost(`"1"`), CodeBadClaims},
		"cost null":                    {cost("null"), CodeBadClaims},
		"count minus zero":             {strings.Replace(good, `"max_tool_calls":1`, `"max_tool_calls":-0`, 1), CodeNotCanonical},
		"count below zero":             {strings.Replace(good, `"max_tool_calls":1`, `"max_tool_calls":-1`, 1), CodeBadClaims},
		"count with a fraction":        {strings.Replace(good, `"max_tool_calls":1`, `"max_tool_calls":1.0`, 1), CodeBadClaims},
		"tools null":                   {strings.Replace(good, `"max_tool_calls":1`, `"max_tool_calls":1,"wrap_up_tools":null`, 1), CodeBadClaims},
		"a tool twice":                 {strings.Replace(good, `"max_tool_calls":1`, `"max_tool_calls":1,"wrap_up_tools":["a","a"]`, 1), CodeBadClaims},
		"an empty alias":               {strings.Replace(good, `"agent-example"`, `""`, 1), CodeBadClaims},
		"an escape that says the same": {strings.Replace(good, `run-1`, `run-\u0031`, 1), CodeNotCanonical},
		"kid twice":                    {strings.Replace(good, `"kid":"k1"`, `"kid":"zz","kid":"k1"`, 1), CodeNotCanonical},
		"no kid":                       {strings.Replace(good, `"kid":"k1",`, ``, 1), CodeUnknownKID},
		"a list":                       {`[]`, CodeMalformed},
		"two objects":                  {good + `{}`, CodeMalformed},
		"not a number JSON knows":      {cost("NaN"), CodeMalformed},
		"a newline after the object":   {good + "\n", CodeNotCanonical},
		"a key in another letter case": {strings.Replace(good, `"run_id"`, `"Run_id"`, 1), CodeBadClaims},
	} {
		if _, err := VerifyRunToken(signedBody(key, c.body), check); codeOf(err) != c.want {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// The base64 decoder of the standard library skips line ends; a token has none.
	broken := token[:20] + "\r\n" + token[20:]
	if _, err := VerifyRunToken(broken, check); codeOf(err) != CodeMalformed {
		t.Errorf("a line end inside a part: %v", err)
	}
}

func TestVerifierNamesExactlyOneCaller(t *testing.T) {
	key := aKey(t)
	token, err := MintRunToken(key, aClaims(), aNow, aNow)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ keyAlias, profile string }{
		"neither": {}, "both": {"agent-example", "profile:example"},
	} {
		claims, err := VerifyRunToken(token, Verification{
			Keys: map[string]Key{"k1": key}, Audience: AudienceGateway, Now: aNow, TraceID: aTraceID,
			KeyAlias: c.keyAlias, Profile: c.profile,
		})
		if err == nil || codeOf(err) != "" || claims.RunID != "" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTimes(t *testing.T) {
	key, claims := aKey(t), aClaims()
	token, err := MintRunToken(key, claims, aNow.Add(900*time.Millisecond), aNow)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		now  time.Time
		want Code
	}{
		"the last instant":  {aNow.Add(DeadlineGrace - time.Nanosecond), ""},
		"at exp":            {aNow.Add(DeadlineGrace), CodeExpired},
		"at the skew":       {aNow.Add(-MaxSkew), ""},
		"past the skew":     {aNow.Add(-MaxSkew - time.Nanosecond), CodeNotYetValid},
		"no clock":          {time.Time{}, CodeNotYetValid},
		"a clock far ahead": {time.Unix(1<<60, 0), CodeExpired},
	} {
		_, err := VerifyRunToken(token, Verification{
			Keys: map[string]Key{"k1": key}, Audience: AudienceGateway, Now: c.now, TraceID: aTraceID, KeyAlias: claims.KeyAlias,
		})
		if codeOf(err) != c.want {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestMintRefuses(t *testing.T) {
	key := aKey(t)
	for name, change := range map[string]func(*Claims){
		"no run id":                 func(c *Claims) { c.RunID = "" },
		"a gateway token, no alias": func(c *Claims) { c.KeyAlias = "" },
		"a broker token with one":   func(c *Claims) { c.Audience = AudienceBroker },
		"a negative budget":         func(c *Claims) { c.Budgets.MaxToolCalls = -1 },
		"a negative cost":           func(c *Claims) { n := MicroUSD(-1); c.Budgets.MaxCost = &n },
		"a profile out of pattern":  func(c *Claims) { c.Profile = "profile:\u00e9" },
	} {
		claims := aClaims()
		change(&claims)
		if token, err := MintRunToken(key, claims, aNow, aNow); token != "" || codeOf(err) != CodeBadClaims {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := MintRunToken(Key{}, aClaims(), aNow, aNow); err == nil {
		t.Error("minted without a key")
	}
	if _, err := NewKey(make([]byte, MinKeyBytes-1)); err == nil {
		t.Error("a short key")
	}
}

func TestNewKeyCopies(t *testing.T) {
	secret := []byte(aKeyText)
	key, err := NewKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	before := sign(key, "x")
	secret[0]++
	if sign(key, "x") != before {
		t.Error("the caller's buffer is the key")
	}
}

func TestNothingPrintsAKeyOrAClaim(t *testing.T) {
	key, claims := aKey(t), aClaims()
	token, err := MintRunToken(key, claims, aNow, aNow)
	if err != nil {
		t.Fatal(err)
	}
	// Private fields are walked without their methods: the case that matters.
	holder := struct {
		key    Key
		claims *Claims
	}{key, &claims}
	printed := ""
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q", "%d"} {
		for _, value := range []any{key, &key, claims, &claims, holder, map[string]Key{"k": key},
			Verification{Keys: map[string]Key{"k": key}}} {
			printed += fmt.Sprintf(verb, value) + "\n"
		}
	}
	_, refused := VerifyRunToken(token, Verification{
		Keys: map[string]Key{"k1": key}, Audience: "svc:other", Now: aNow, Profile: "profile:example",
	})
	printed += refused.Error() + fmt.Sprintf("%#v", refused)
	secretForms := []string{
		aKeyText, fmt.Sprintf("%x", aKeyText), "84 69 83 84", "0x54, 0x45, 0x53",
		token, strings.Split(token, ".")[2],
	}
	for _, secret := range secretForms {
		if strings.Contains(printed, secret) {
			t.Errorf("%q is printed", secret)
		}
	}
	for _, v := range []any{claims, &claims} {
		if got := fmt.Sprintf("%+v %#v", v, v); strings.Contains(got, "run-1") {
			t.Errorf("claims print themselves: %s", got)
		}
	}
}

// What log/slog and encoding/json show, and the one case the package comment
// says is not covered.
func TestNothingLogsOrMarshalsAKeyOrAClaim(t *testing.T) {
	key, claims := aKey(t), aClaims()
	type exported struct {
		K Key
		C Claims
		P *Claims
	}
	type private struct {
		k Key
		p *Claims
	}
	values := []any{
		key, &key, claims, &claims, exported{key, claims, &claims}, &exported{key, claims, &claims},
		private{key, &claims}, struct{ h private }{private{key, &claims}},
		[]Claims{claims}, map[string]Claims{"c": claims}, []Key{key},
	}
	var out bytes.Buffer
	for _, handler := range []slog.Handler{slog.NewJSONHandler(&out, nil), slog.NewTextHandler(&out, nil)} {
		for _, value := range values {
			slog.New(handler).Info("x", "value", value)
		}
	}
	for _, value := range values {
		text, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(text)
	}
	for _, secret := range []string{
		aKeyText, fmt.Sprintf("%x", aKeyText), "84 69 83 84", "VEVTVCBPTkxZ",
		"run-1", "agent-example", "profile:example", aTraceID,
	} {
		if strings.Contains(out.String(), secret) {
			t.Errorf("%q is written:\n%s", secret, out.String())
		}
	}

	held := struct {
		k Key
		c Claims
	}{key, claims}
	printed := fmt.Sprintf("%+v", held)
	if !strings.Contains(printed, "run-1") {
		t.Error("claims in a private field no longer print: the package comment is out of date")
	}
	if strings.Contains(printed, "84 69 83 84") || strings.Contains(printed, aKeyText) {
		t.Errorf("the key prints from a private field: %s", printed)
	}
}

func TestAKeyUnderTheEmptyKidIsRefused(t *testing.T) {
	key := aKey(t)
	token, err := MintRunToken(key, aClaims(), aNow, aNow)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := VerifyRunToken(token, Verification{
		Keys: map[string]Key{"k1": key, "": key}, Audience: AudienceGateway, Now: aNow,
		TraceID: aTraceID, KeyAlias: "agent-example",
	})
	if err == nil || codeOf(err) != "" || claims.RunID != "" {
		t.Errorf("%v", err)
	}
}

// Each committed seed reaches the check its file is named for.
func TestEverySeedReachesItsCheck(t *testing.T) {
	keys := testKeys(t, readVectors[tokenVectors](t, runTokenVectors))
	for target, want := range map[string]map[string]Code{
		"FuzzRunToken":    {"cost-with-a-capital-exponent": CodeNotCanonical, "empty-parts": CodeMalformed},
		"FuzzTraceparent": {"accepted": "", "upper-case": CodeMalformed},
	} {
		entries, err := os.ReadDir("testdata/fuzz/" + target)
		if err != nil {
			t.Fatal(err)
		}
		seeds := fuzzseed.Corpus(t, target)
		if len(entries) != len(want) || len(seeds) != len(want) {
			t.Fatalf("%s: %d seeds, %d expected", target, len(seeds), len(want))
		}
		for i, entry := range entries {
			code, named := want[entry.Name()]
			if !named {
				t.Fatalf("%s/%s: no expected check", target, entry.Name())
			}
			data := seeds[i][0].(string)
			if target == "FuzzTraceparent" {
				_, err = ParseTraceparent(data)
			} else {
				if seeds[i][1].(bool) {
					data = signedBody(keys["test-1"], data)
				}
				_, _, err = accepting(keys, VerifyRunToken, data)
			}
			if codeOf(err) != code || (code == "") != (err == nil) {
				t.Errorf("%s/%s: %v, want %q", target, entry.Name(), err, code)
			}
		}
	}
}
