// SPDX-License-Identifier: Apache-2.0

package runauth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
