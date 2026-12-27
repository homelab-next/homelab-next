// SPDX-License-Identifier: Apache-2.0

package trace

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"regexp"
	"slices"
	"testing"
	"time"
)

// The repository's own vectors, which the Python implementation generates and
// its tests hold it to. They are read in place, never copied into this module.
const (
	runTokenVectors     = "../../../conformance/fixtures/run_token_vectors.json"
	traceContextVectors = "../../../conformance/fixtures/trace_context_vectors.json"
)

type tokenVectors struct {
	Description    string            `json:"description"`
	Header         string            `json:"header"`
	Prefix         string            `json:"prefix"`
	DeadlineGraceS int               `json:"deadline_grace_s"`
	MaxSkewS       int               `json:"max_skew_s"`
	MaxTokenChars  int               `json:"max_token_chars"`
	TestKeys       map[string]string `json:"test_keys"`
	Mint           []mintVector      `json:"mint"`
	Verify         []verifyVector    `json:"verify"`
}

type mintVector struct {
	Name     string  `json:"name"`
	Now      float64 `json:"now"`
	Deadline float64 `json:"deadline"`
	Inputs   struct {
		TraceID  string `json:"trace_id"`
		RunID    string `json:"run_id"`
		Profile  string `json:"profile"`
		Aud      string `json:"aud"`
		KID      string `json:"kid"`
		KeyAlias string `json:"key_alias"`
		Budgets  struct {
			MaxInputTokens  int64        `json:"max_input_tokens"`
			MaxOutputTokens int64        `json:"max_output_tokens"`
			MaxRuntimeS     int64        `json:"max_runtime_s"`
			MaxToolCalls    int64        `json:"max_tool_calls"`
			MaxCostUSD      *json.Number `json:"max_cost_usd"`
			WrapUpCalls     *int64       `json:"wrap_up_calls"`
			WrapUpTools     []string     `json:"wrap_up_tools"`
		} `json:"budgets"`
	} `json:"inputs"`
	Prefix    string `json:"prefix"`
	Claims    string `json:"claims"`
	MACSHA256 string `json:"mac_sha256"`
}

type verifyVector struct {
	Name         string  `json:"name"`
	Prefix       string  `json:"prefix"`
	Claims       string  `json:"claims"`
	MACSHA256    string  `json:"mac_sha256"`
	Suffix       string  `json:"suffix"`
	BodyLastChar string  `json:"body_last_char"`
	MACLastChar  string  `json:"mac_last_char"`
	Audience     string  `json:"audience"`
	Now          int64   `json:"now"`
	TraceID      *string `json:"trace_id"`
	KeyAlias     string  `json:"key_alias"`
	Profile      string  `json:"profile"`
	Expect       struct {
		OK       bool   `json:"ok"`
		RunID    string `json:"run_id"`
		Code     Code   `json:"code"`
		Mismatch bool   `json:"mismatch"`
	} `json:"expect"`
}

type contextVectors struct {
	Description string   `json:"description"`
	Header      string   `json:"header"`
	Grammar     string   `json:"grammar"`
	RefusedIDs  []string `json:"refused_ids"`
	Vectors     []struct {
		Name    string `json:"name"`
		Value   string `json:"value"`
		OK      bool   `json:"ok"`
		TraceID string `json:"trace_id"`
		SpanID  string `json:"span_id"`
		Flags   string `json:"flags"`
		Code    Code   `json:"code"`
	} `json:"vectors"`
}

// readVectors fails on a member this test does not know: a vector that says
// more than is checked here would pass for being half read.
func readVectors[T any](tb testing.TB, path string) T {
	tb.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		tb.Fatal(err)
	}
	var out T
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&out); err != nil {
		tb.Fatalf("%s: %v", path, err)
	}
	return out
}

func testKeys(tb testing.TB, vectors tokenVectors) map[string]Key {
	tb.Helper()
	keys := map[string]Key{}
	for kid, text := range vectors.TestKeys {
		key, err := NewKey([]byte(text))
		if err != nil {
			tb.Fatal(err)
		}
		keys[kid] = key
	}
	return keys
}

// token puts a verify vector's parts together as its description says.
func (v verifyVector) token(tb testing.TB) string {
	tb.Helper()
	replace := func(part, last string) string {
		if last == "" {
			return part
		}
		return part[:len(part)-1] + last
	}
	mac, err := hex.DecodeString(v.MACSHA256)
	if err != nil {
		tb.Fatal(err)
	}
	body := replace(base64.RawURLEncoding.EncodeToString([]byte(v.Claims)), v.BodyLastChar)
	return v.Prefix + "." + body + "." + replace(base64.RawURLEncoding.EncodeToString(mac), v.MACLastChar) + v.Suffix
}

func (v verifyVector) verification(keys map[string]Key) Verification {
	out := Verification{Keys: keys, Audience: v.Audience, Now: time.Unix(v.Now, 0), KeyAlias: v.KeyAlias, Profile: v.Profile}
	if v.TraceID != nil {
		out.TraceID = *v.TraceID
	}
	return out
}

// at is a vector's time, which may have a fraction of a second.
func at(seconds float64) time.Time {
	whole, fraction := math.Modf(seconds)
	return time.Unix(int64(whole), int64(fraction*1e9))
}

func TestRunTokenVectors(t *testing.T) {
	vectors := readVectors[tokenVectors](t, runTokenVectors)
	if vectors.Header != RunTokenHeader || vectors.Prefix != Prefix || vectors.MaxTokenChars != MaxTokenChars ||
		time.Duration(vectors.DeadlineGraceS)*time.Second != DeadlineGrace ||
		time.Duration(vectors.MaxSkewS)*time.Second != MaxSkew {
		t.Fatal("the vectors' constants are not this package's")
	}
	if len(vectors.Mint) == 0 || len(vectors.Verify) == 0 {
		t.Fatal("no vectors")
	}
	keys := testKeys(t, vectors)

	for _, v := range vectors.Mint {
		t.Run("mint/"+v.Name, func(t *testing.T) {
			in := v.Inputs
			claims := Claims{
				Audience: in.Aud, KeyID: in.KID, TraceID: in.TraceID, RunID: in.RunID, Profile: in.Profile,
				KeyAlias: in.KeyAlias,
				Budgets: Budgets{
					MaxInputTokens: in.Budgets.MaxInputTokens, MaxOutputTokens: in.Budgets.MaxOutputTokens,
					MaxRuntimeS: in.Budgets.MaxRuntimeS, MaxToolCalls: in.Budgets.MaxToolCalls,
					WrapUpCalls: in.Budgets.WrapUpCalls, WrapUpTools: in.Budgets.WrapUpTools,
				},
			}
			if in.Budgets.MaxCostUSD != nil {
				cost, ok := costOf(*in.Budgets.MaxCostUSD)
				if !ok {
					t.Fatalf("the input cost %s is refused", *in.Budgets.MaxCostUSD)
				}
				claims.Budgets.MaxCost = &cost
			}
			token, err := MintRunToken(keys[in.KID], claims, at(v.Now), at(v.Deadline))
			if err != nil {
				t.Fatal(err)
			}
			want := verifyVector{Prefix: v.Prefix, Claims: v.Claims, MACSHA256: v.MACSHA256}.token(t)
			if token != want {
				t.Errorf("minted\n%s\nwant\n%s", token, want)
			}
		})
	}

	for _, v := range vectors.Verify {
		t.Run("verify/"+v.Name, func(t *testing.T) {
			claims, err := VerifyRunToken(v.token(t), v.verification(keys))
			if v.Expect.OK {
				if err != nil || claims.RunID != v.Expect.RunID {
					t.Fatalf("run id %q, error %v; want %q", claims.RunID, err, v.Expect.RunID)
				}
				return
			}
			var refusal *Error
			if !errors.As(err, &refusal) {
				t.Fatalf("error %v, want %q", err, v.Expect.Code)
			}
			if refusal.Code != v.Expect.Code || refusal.Mismatch() != v.Expect.Mismatch {
				t.Errorf("%q (mismatch %t), want %q (%t)", refusal.Code, refusal.Mismatch(), v.Expect.Code, v.Expect.Mismatch)
			}
			if claims.RunID != "" || claims.TraceID != "" {
				t.Error("claims come with a refusal")
			}
		})
	}
}

func TestTraceContextVectors(t *testing.T) {
	vectors := readVectors[contextVectors](t, traceContextVectors)
	if vectors.Header != Header || len(vectors.Vectors) == 0 {
		t.Fatal("another header, or no vectors")
	}
	grammar := regexp.MustCompile("^(?:" + vectors.Grammar + ")$")
	for _, v := range vectors.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			got, err := ParseTraceparent(v.Value)
			if !v.OK {
				var refusal *Error
				if !errors.As(err, &refusal) || refusal.Code != v.Code || got != (Traceparent{}) {
					t.Fatalf("%+v, %v; want %q", got, err, v.Code)
				}
				return
			}
			flags, hexErr := hex.DecodeString(v.Flags)
			if hexErr != nil {
				t.Fatal(hexErr)
			}
			if want := (Traceparent{TraceID: v.TraceID, SpanID: v.SpanID, Flags: flags[0]}); err != nil || got != want {
				t.Fatalf("%+v, %v; want %+v", got, err, want)
			}
			if !grammar.MatchString(v.Value) || slices.Contains(vectors.RefusedIDs, got.TraceID) ||
				slices.Contains(vectors.RefusedIDs, got.SpanID) {
				t.Error("an accepted vector that the file's own grammar refuses")
			}
			made, err := MakeTraceparent(got.TraceID, got.SpanID, got.Flags)
			if err != nil || made != v.Value {
				t.Errorf("made %q, %v", made, err)
			}
		})
	}
}
