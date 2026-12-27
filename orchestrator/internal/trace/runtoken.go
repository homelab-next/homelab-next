// SPDX-License-Identifier: Apache-2.0

package trace

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The run token: Prefix "." base64url(claims) "." base64url(HMAC-SHA256),
// the MAC over the first two parts as written, no padding.
const (
	// RunTokenHeader carries the token to a verifier.
	RunTokenHeader = "X-HNX-Run-Token"
	// Prefix is the token's format and version.
	Prefix = "hnxrun1"
	// MaxTokenChars bounds a token; a longer one is refused undecoded.
	MaxTokenChars = 4096
	// DeadlineGrace is what exp adds to the run's deadline.
	DeadlineGrace = 60 * time.Second
	// MaxSkew is how far in the future iat may be.
	MaxSkew = 60 * time.Second
	// MinKeyBytes is the shortest key NewKey takes: the MAC's own size.
	MinKeyBytes = sha256.Size

	// AudienceGateway is the gateway's service id; its tokens name a key alias.
	AudienceGateway = "svc:llm-gateway"
	// AudienceBroker is the broker's service id.
	AudienceBroker = "svc:broker"
)

// The limits of the claims. Every text claim is held to a pattern that admits
// no character JSON escapes, so there is one way to write it.
const (
	maxTools     = 64
	maxToolChars = 1943 // of all the names together
	maxInteger   = 1<<53 - 1
	maxUSD       = 1_000_000_000
	microPerUSD  = 1_000_000
	costDecimals = 6
)

const slug = `[a-z][a-z0-9]*(?:-[a-z0-9]+)*`

var (
	audiencePattern = regexp.MustCompile(`^svc:` + slug + `$`)
	profilePattern  = regexp.MustCompile(`^profile:` + slug + `$`)
	aliasPattern    = regexp.MustCompile(`^` + slug + `$`)
	kidPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	runIDPattern    = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)
	toolPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
)

var encoding = base64.RawURLEncoding.Strict()

// Key is one verifier's MAC key. It does not print: the bytes sit behind a
// function, so not even a formatter that walks a struct's private fields
// reaches them.
type Key struct{ secret func() []byte }

// NewKey copies secret into a Key.
func NewKey(secret []byte) (Key, error) {
	if len(secret) < MinKeyBytes {
		return Key{}, errors.New("trace: a run token key is at least 32 bytes")
	}
	held := bytes.Clone(secret)
	return Key{secret: func() []byte { return held }}, nil
}

func (k Key) String() string { return "trace.Key(redacted)" }

// Format writes the same text for every verb.
func (k Key) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, k.String()) }

// LogValue keeps the key out of a log/slog record.
func (k Key) LogValue() slog.Value { return slog.StringValue(k.String()) }

// MicroUSD is an amount in millionths of a dollar, so that a cost is never
// a floating point number.
type MicroUSD int64

// MarshalJSON writes the dollars as the claims do: no fraction for a whole
// number, no exponent, no trailing zero.
func (m MicroUSD) MarshalJSON() ([]byte, error) {
	whole := strconv.FormatInt(int64(m/microPerUSD), 10)
	if rest := int64(m % microPerUSD); rest != 0 {
		whole += "." + strings.TrimRight(fmt.Sprintf("%0*d", costDecimals, rest), "0")
	}
	return []byte(whole), nil
}

// Budgets are a run's limits, as its token carries them. The first four of
// the limits are always there. A nil pointer or a nil slice is a claim that
// is absent; an empty, non-nil WrapUpTools is the empty list.
//
// The fields, here and in Claims, are in the order of their JSON names: the
// canonical form has its keys sorted.
type Budgets struct {
	MaxCost         *MicroUSD `json:"max_cost_usd,omitzero"`
	MaxInputTokens  int64     `json:"max_input_tokens"`
	MaxOutputTokens int64     `json:"max_output_tokens"`
	MaxRuntimeS     int64     `json:"max_runtime_s"`
	MaxToolCalls    int64     `json:"max_tool_calls"`
	WrapUpCalls     *int64    `json:"wrap_up_calls,omitzero"`
	WrapUpTools     []string  `json:"wrap_up_tools,omitzero"`
}

// Claims is what a run token says. It does not print, log or marshal itself;
// the package comment says where that stops.
type Claims struct {
	Audience string  `json:"aud"`
	Budgets  Budgets `json:"budgets"`
	Expires  int64   `json:"exp"` // seconds since 1970
	IssuedAt int64   `json:"iat"`
	// KeyAlias is the run's gateway key, in the gateway's token.
	KeyAlias string `json:"key_alias,omitzero"`
	KeyID    string `json:"kid"`
	Profile  string `json:"profile"`
	RunID    string `json:"run_id"`
	TraceID  string `json:"trace_id"`
}

func (c Claims) String() string { return "trace.Claims(redacted)" }

// Format writes the same text for every verb.
func (c Claims) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// LogValue keeps the claims out of a log/slog record.
func (c Claims) LogValue() slog.Value { return slog.StringValue(c.String()) }

// MarshalJSON writes the redacted text, not the claims: a token's own
// encoding of them is canonical's alone.
func (c Claims) MarshalJSON() ([]byte, error) { return json.Marshal(c.String()) }

// wireClaims is Claims without its methods, so that it marshals its fields.
type wireClaims Claims

// MintRunToken signs a run's claims. IssuedAt and Expires are not read from
// claims: they are now, rounded down to a whole second, and the run's deadline
// plus DeadlineGrace, rounded up. It refuses claims that no verifier would
// accept, among them a gateway token without a key alias and a broker token
// with one.
func MintRunToken(key Key, claims Claims, now, deadline time.Time) (string, error) {
	if key.secret == nil {
		return "", errors.New("trace: no run token key")
	}
	claims.IssuedAt = now.Unix()
	end := deadline.Add(DeadlineGrace)
	claims.Expires = end.Unix()
	if end.Nanosecond() > 0 {
		claims.Expires++
	}
	if !claims.valid() ||
		(claims.Audience == AudienceGateway && claims.KeyAlias == "") ||
		(claims.Audience == AudienceBroker && claims.KeyAlias != "") {
		return "", refuse(CodeBadClaims)
	}
	signed := Prefix + "." + encoding.EncodeToString(claims.canonical())
	token := signed + "." + sign(key, signed)
	if len(token) > MaxTokenChars {
		return "", refuse(CodeTooLong)
	}
	return token, nil
}

func sign(key Key, signed string) string {
	mac := hmac.New(sha256.New, key.secret())
	_, _ = io.WriteString(mac, signed)
	return encoding.EncodeToString(mac.Sum(nil))
}

// Verification is what a verifier knows about the request in front of it.
type Verification struct {
	// Keys maps each kid in use to its key: two during a rotation.
	Keys map[string]Key
	// Audience is the verifier's own service id.
	Audience string
	// Now is the time of the request.
	Now time.Time
	// TraceID is the request's trace id, empty when it carries none.
	TraceID string
	// KeyAlias is the calling gateway key; Profile the profile mapped from
	// the caller. Exactly one is set: KeyAlias by the gateway, whose tokens
	// carry one, Profile by the broker, whose tokens carry none.
	KeyAlias string
	Profile  string
}

// VerifyRunToken returns the claims of a token that is genuine, in time and
// this request's. Every refusal of a token is an *Error, and no claim comes
// with one. A Verification that names neither or both of KeyAlias and Profile,
// or holds a key under the empty kid, is the caller's mistake and is another
// error.
//
// The order of the checks is fixed and is the vectors' description's: nothing
// but what picks the key is read from a token before its MAC has matched.
func VerifyRunToken(token string, v Verification) (Claims, error) {
	if (v.KeyAlias == "") == (v.Profile == "") {
		return Claims{}, errors.New("trace: a verifier sets KeyAlias or Profile, exactly one")
	}
	// The empty kid is what a token with none would ask for.
	if _, held := v.Keys[""]; held {
		return Claims{}, errors.New("trace: a key set names every key")
	}
	claims, err := read(token, v.Keys)
	if err != nil {
		return Claims{}, err
	}
	var code Code
	switch {
	case claims.Audience != v.Audience:
		code = CodeWrongAudience
	case (claims.KeyAlias != "") != (v.KeyAlias != ""):
		code = CodeBadClaims
	case !v.Now.Before(time.Unix(claims.Expires, 0)):
		code = CodeExpired
	case time.Unix(claims.IssuedAt, 0).After(v.Now.Add(MaxSkew)):
		code = CodeNotYetValid
	case v.KeyAlias != claims.KeyAlias:
		code = CodeWrongKeyAlias
	case v.Profile != "" && v.Profile != claims.Profile:
		code = CodeWrongProfile
	case v.TraceID != claims.TraceID:
		code = CodeWrongTrace
	default:
		return claims, nil
	}
	return Claims{}, refuse(code)
}

// read takes a token apart and returns its claims once the MAC, the claims
// and the encoding all hold.
func read(token string, keys map[string]Key) (Claims, error) {
	none := Claims{}
	if len(token) > MaxTokenChars {
		return none, refuse(CodeMalformed)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != Prefix || !base64URLText(parts[1]) || !base64URLText(parts[2]) {
		return none, refuse(CodeMalformed)
	}
	body, err := encoding.DecodeString(parts[1])
	if err != nil || !ascii(body) || !json.Valid(body) {
		return none, refuse(CodeMalformed)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var value any
	// A member that comes twice is kept once, the last: the claims are then
	// shorter than the text, which the canonical comparison refuses.
	err = decoder.Decode(&value)
	object, isObject := value.(map[string]any)
	if err != nil || !isObject {
		return none, refuse(CodeMalformed)
	}
	kid, isText := object["kid"].(string)
	key, ok := keys[kid]
	if !isText || !ok || key.secret == nil {
		return none, refuse(CodeUnknownKID)
	}
	// The MAC is compared as text, so only its one spelling matches.
	if !hmac.Equal([]byte(parts[2]), []byte(sign(key, parts[0]+"."+parts[1]))) {
		return none, refuse(CodeBadMAC)
	}
	claims, ok := claimsOf(object)
	if !ok || !claims.valid() {
		return none, refuse(CodeBadClaims)
	}
	if !bytes.Equal(claims.canonical(), body) {
		return none, refuse(CodeNotCanonical)
	}
	return claims, nil
}

func base64URLText(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return s != ""
}

func ascii(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return false
		}
	}
	return true
}

// fields takes members out of an object and remembers whether every one it
// took had the right type, so that what is left over is unknown.
type fields struct {
	object map[string]any
	bad    bool
}

func (f *fields) take(name string) (any, bool) {
	value, ok := f.object[name]
	delete(f.object, name)
	return value, ok
}

func (f *fields) text(name string) string {
	value, _ := f.take(name)
	s, ok := value.(string)
	f.bad = f.bad || !ok
	return s
}

func (f *fields) integer(name string) int64 {
	value, _ := f.take(name)
	n, ok := integerOf(value)
	f.bad = f.bad || !ok
	return n
}

// integerOf reads a JSON integer written as digits, from 0 to 2^53-1.
func integerOf(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(string(number), 10, 64)
	return n, err == nil && n >= 0 && n <= maxInteger
}

// costOf reads a JSON number as millionths of a dollar: from 0 to the limit,
// with at most six decimals. Like every implementation it judges the number a
// double reads the text as. That decides only which refusal a text gets: a
// token is accepted only when its text is the canonical one of the result.
func costOf(value any) (MicroUSD, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	dollars, err := strconv.ParseFloat(string(number), 64)
	if err != nil || !(dollars >= 0 && dollars <= maxUSD) {
		return 0, false
	}
	// The shortest decimal of the double; Abs for the double's minus zero.
	whole, fraction, _ := strings.Cut(strconv.FormatFloat(math.Abs(dollars), 'f', -1, 64), ".")
	if len(fraction) > costDecimals {
		return 0, false
	}
	micro, err := strconv.ParseInt(whole+fraction+strings.Repeat("0", costDecimals-len(fraction)), 10, 64)
	return MicroUSD(micro), err == nil
}

// claimsOf reads the claims' types and refuses a member it does not know.
// The object is consumed.
func claimsOf(object map[string]any) (Claims, bool) {
	top := fields{object: object}
	claims := Claims{
		Audience: top.text("aud"), KeyID: top.text("kid"), TraceID: top.text("trace_id"),
		RunID: top.text("run_id"), Profile: top.text("profile"),
		IssuedAt: top.integer("iat"), Expires: top.integer("exp"),
	}
	if _, there := top.object["key_alias"]; there {
		claims.KeyAlias = top.text("key_alias")
		// A present alias is never the empty one, which reads as absent.
		top.bad = top.bad || claims.KeyAlias == ""
	}
	raw, _ := top.take("budgets")
	members, ok := raw.(map[string]any)
	if !ok || top.bad || len(top.object) != 0 {
		return Claims{}, false
	}
	in := fields{object: members}
	budgets := &claims.Budgets
	budgets.MaxInputTokens = in.integer("max_input_tokens")
	budgets.MaxOutputTokens = in.integer("max_output_tokens")
	budgets.MaxRuntimeS = in.integer("max_runtime_s")
	budgets.MaxToolCalls = in.integer("max_tool_calls")
	if value, there := in.take("max_cost_usd"); there {
		cost, ok := costOf(value)
		budgets.MaxCost, in.bad = &cost, in.bad || !ok
	}
	if _, there := in.object["wrap_up_calls"]; there {
		calls := in.integer("wrap_up_calls")
		budgets.WrapUpCalls = &calls
	}
	if value, there := in.take("wrap_up_tools"); there {
		list, ok := value.([]any)
		in.bad = in.bad || !ok
		budgets.WrapUpTools = []string{}
		for _, item := range list {
			name, ok := item.(string)
			in.bad = in.bad || !ok
			budgets.WrapUpTools = append(budgets.WrapUpTools, name)
		}
	}
	return claims, !in.bad && len(in.object) == 0
}

func matches(pattern *regexp.Regexp, s string, limit int) bool {
	return len(s) <= limit && pattern.MatchString(s)
}

// valid holds the rules of the claims' values, for minting and verifying.
func (c *Claims) valid() bool {
	b := &c.Budgets
	switch {
	case !matches(audiencePattern, c.Audience, 128), !matches(runIDPattern, c.RunID, 128),
		!matches(profilePattern, c.Profile, 128), !matches(kidPattern, c.KeyID, 64):
		return false
	case c.KeyAlias != "" && !matches(aliasPattern, c.KeyAlias, 64):
		return false
	case len(c.TraceID) != traceIDChars || !lowerHex(c.TraceID) || allZero(c.TraceID):
		return false
	}
	calls := int64(0)
	if b.WrapUpCalls != nil {
		calls = *b.WrapUpCalls
	}
	// A run has some input, output and time; it may have no tool call.
	positive := []int64{b.MaxInputTokens, b.MaxOutputTokens, b.MaxRuntimeS}
	counts := append(positive, b.MaxToolCalls, calls, c.IssuedAt, c.Expires)
	if slices.ContainsFunc(counts, func(n int64) bool { return n < 0 || n > maxInteger }) ||
		slices.Contains(positive, 0) || c.Expires <= c.IssuedAt {
		return false
	}
	if b.MaxCost != nil && (*b.MaxCost < 0 || *b.MaxCost > maxUSD*microPerUSD) {
		return false
	}
	if len(b.WrapUpTools) > maxTools {
		return false
	}
	total, seen := 0, map[string]bool{}
	for _, name := range b.WrapUpTools {
		if !toolPattern.MatchString(name) || seen[name] {
			return false
		}
		total, seen[name] = total+len(name), true
	}
	return total <= maxToolChars
}

// canonical writes valid claims in their one form: keys sorted, no spaces.
func (c *Claims) canonical() []byte {
	// Strings, integers and a MicroUSD cannot fail to marshal, and no claim
	// that valid() passes holds a character the encoder would escape.
	out, _ := json.Marshal((*wireClaims)(c))
	return out
}

// ValidBudgets reports whether a run token can carry b: the rules MintRunToken holds the budgets
// claim to, so a site's budgets are refused when they are loaded, not when a run starts.
func ValidBudgets(b Budgets) bool {
	c := Claims{Audience: AudienceGateway, KeyID: "k", RunID: "r", Profile: "profile:p",
		TraceID: strings.Repeat("1", traceIDChars), IssuedAt: 1, Expires: 2, Budgets: b}
	return c.valid()
}
