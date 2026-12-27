// SPDX-License-Identifier: Apache-2.0

package runauth

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/backends"
	"github.com/homelab-next/homelab-next/orchestrator/internal/config"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/trace"
)

func TestLoadReadsEveryKeyAndSaysNoValue(t *testing.T) {
	dir := t.TempDir()
	file := func(name, body string) config.SecretRef {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return config.SecretRef{File: p}
	}
	none := func(string) (string, bool) { return "", false }
	tokens := func(next config.SecretRef) *config.RunTokens {
		return &config.RunTokens{Gateway: &config.TokenKeys{SigningKid: "k1", Keys: map[string]config.SecretRef{
			"k1": file("k1", "  an example run token key, 32 bytes or more\n"), "k2": next}}}
	}
	if k, err := Load(tokens(file("k2", "the next example key, also 32 bytes long\n")), none); err != nil || k == nil {
		t.Fatalf("%v", err)
	}
	if k, err := Load(nil, none); err != nil || k != nil {
		t.Fatalf("no block: %v %v", k, err)
	}
	for name, next := range map[string]config.SecretRef{
		"short": file("short", "too-short-value"), "empty": file("empty", "\n"),
		"long": file("long", strings.Repeat("x", maxKeyFile+1)), "absent": {File: filepath.Join(dir, "absent")},
		"unset": {Env: "UNSET"},
	} {
		_, err := Load(tokens(next), none)
		if err == nil || strings.Contains(err.Error(), "too-short-value") || !strings.Contains(err.Error(), "keys.k2") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A run readmitted before the old executor returned keeps the newer token when the old one
// releases its own.
func TestAReleaseDropsOnlyItsOwnToken(t *testing.T) {
	keys, err := Load(&config.RunTokens{Gateway: &config.TokenKeys{SigningKid: "k1", Keys: map[string]config.SecretRef{"k1": {Env: "K"}}}},
		func(string) (string, bool) { return "an example run token key, 32 bytes or more", true })
	if err != nil {
		t.Fatal(err)
	}
	s := NewSource()
	s.SetKeys(keys)
	issue := func() func() {
		names, release, err := s.Issue(Run{RunID: "r1", TraceID: "0af7651916cd43dd8448eb211c80319c", AgentKey: "watcher", KeyAlias: "watcher",
			Budgets: trace.Budgets{MaxInputTokens: 1, MaxOutputTokens: 1, MaxRuntimeS: 1}}, time.Now(), time.Now().Add(time.Minute))
		if err != nil || len(names) != 1 {
			t.Fatal(names, err)
		}
		return release
	}
	old := issue()
	newer := issue()
	old()
	if _, err := s.RunToken("r1", runner.RunTokenGateway); err != nil {
		t.Fatal("the old executor's release dropped the newer token")
	}
	newer()
	if _, err := s.RunToken("r1", runner.RunTokenGateway); err == nil {
		t.Fatal("a released token is still held")
	}
}

// The broker's token names no key alias, needs none, and is signed with the broker's own key; a
// key value the gateway holds is refused under any name.
func TestTheBrokersTokenHasItsOwnKey(t *testing.T) {
	values := map[string]string{"G": "an example gateway token key, 32 bytes or more",
		"B": "an example broker token key, 32 bytes or more"}
	values["SAME"] = values["G"]
	lookup := func(n string) (string, bool) { v, ok := values[n]; return v, ok }
	one := func(env string) *config.TokenKeys {
		return &config.TokenKeys{SigningKid: "k1", Keys: map[string]config.SecretRef{"k1": {Env: env}}}
	}
	_, err := Load(&config.RunTokens{Gateway: one("G"), Broker: one("SAME")}, lookup)
	if err == nil || !strings.Contains(err.Error(), "run_tokens.broker.keys.k1") || strings.Contains(err.Error(), values["G"]) {
		t.Fatalf("a shared key: %v", err)
	}
	run := Run{RunID: "r1", TraceID: "0af7651916cd43dd8448eb211c80319c", AgentKey: "watcher",
		Budgets: trace.Budgets{MaxInputTokens: 1, MaxOutputTokens: 1, MaxRuntimeS: 1}}
	for name, c := range map[string]struct {
		tokens *config.RunTokens
		alias  string
		want   []string
	}{
		"both":                  {&config.RunTokens{Gateway: one("G"), Broker: one("B")}, "watcher", []string{runner.RunTokenGateway, runner.RunTokenBroker}},
		"both, no key alias":    {&config.RunTokens{Gateway: one("G"), Broker: one("B")}, "", []string{runner.RunTokenBroker}},
		"the broker's alone":    {&config.RunTokens{Broker: one("B")}, "watcher", []string{runner.RunTokenBroker}},
		"the gateway's, no key": {&config.RunTokens{Gateway: one("G")}, "", nil},
	} {
		keys, err := Load(c.tokens, lookup)
		if err != nil {
			t.Fatal(name, err)
		}
		s := NewSource()
		s.SetKeys(keys)
		r := run
		r.KeyAlias = c.alias
		now := time.Now()
		names, release, err := s.Issue(r, now, now.Add(time.Minute))
		if err != nil || !slices.Equal(names, c.want) {
			t.Fatal(name, names, err)
		}
		for _, n := range names {
			token, err := s.RunToken("r1", n)
			if err != nil {
				t.Fatal(name, err)
			}
			res := &backends.Result{Response: "echoed " + string(token), Usage: map[string]any{"x": string(token)}}
			s.Scrub("r1", res)
			if res.Response != "echoed [run-token]" || res.Usage["x"] != "[run-token]" {
				t.Fatal(name, n, "not scrubbed")
			}
			if n != runner.RunTokenBroker {
				continue
			}
			key, _ := trace.NewKey([]byte(values["B"]))
			if _, err := trace.VerifyRunToken(string(token), trace.Verification{Keys: map[string]trace.Key{"k1": key},
				Audience: trace.AudienceBroker, Now: now, TraceID: r.TraceID, Profile: "profile:watcher"}); err != nil {
				t.Fatal(name, err)
			}
		}
		release()
	}
}

// Every value of both sets is compared, not only the signing keys', and a variable's value is
// compared as a file's is, without the space around it.
func TestNoValueServesBothVerifiers(t *testing.T) {
	const a, b, c = "an example run token key A, 32 bytes or more", "an example run token key B, 32 bytes or more",
		"an example run token key C, 32 bytes or more"
	values := map[string]string{"A": a, "B": b, "C": c, "A_LINE": a + "\n", "B_AGAIN": b}
	lookup := func(n string) (string, bool) { v, ok := values[n]; return v, ok }
	two := func(k1, k2 string) *config.TokenKeys {
		return &config.TokenKeys{SigningKid: "k1", Keys: map[string]config.SecretRef{"k1": {Env: k1}, "k2": {Env: k2}}}
	}
	for name, tokens := range map[string]*config.RunTokens{
		"the gateway's next key":         {Gateway: two("A", "B"), Broker: two("B_AGAIN", "C")},
		"the broker's next key":          {Gateway: two("A", "B"), Broker: two("C", "B_AGAIN")},
		"a newline on the gateway's one": {Gateway: two("A_LINE", "B"), Broker: two("A", "C")},
		"a newline on the broker's one":  {Gateway: two("A", "B"), Broker: two("A_LINE", "C")},
	} {
		if _, err := Load(tokens, lookup); err == nil {
			t.Error(name, "was taken")
		}
	}
}
