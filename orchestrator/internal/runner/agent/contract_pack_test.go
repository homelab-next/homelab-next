// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

func packSession() runner.Session {
	s := session()
	s.Trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	s.Pack = &runner.PackInput{ID: "sha256:" + strings.Repeat("a", 64), Data: []byte(`{"text":"x"}`)}
	return s
}

// ADR-0068 decision 13: a provider that claims 1.0 gets today's spec byte for byte, whatever the
// session holds; one that claims 1.1 gets the pack, in a spec 1.1.
func TestSpec_ThePackOnlyForAProviderThatClaimsIt(t *testing.T) {
	spec := func(version string, s runner.Session) string {
		r := newRunner(t, func(c *Config) { c.ContractVersion = version })
		sp, err := r.buildSpec(s, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(sp)
		return string(raw)
	}
	bare := packSession()
	bare.Pack = nil
	today := spec("", bare)
	if !strings.HasPrefix(today, `{"spec_version":"1.0",`) || strings.Contains(today, `"pack"`) {
		t.Fatalf("spec = %s", today)
	}
	for _, v := range []string{"", "1.0"} {
		if got := spec(v, packSession()); got != today {
			t.Errorf("claim %q: spec = %s, want %s", v, got, today)
		}
	}
	if got := spec("1.1", bare); got != today {
		t.Errorf("no pack: spec = %s", got)
	}
	got := spec("1.1", packSession())
	if !strings.HasPrefix(got, `{"spec_version":"1.1",`) ||
		!strings.Contains(got, `"pack":{"credential":"pack","id":"sha256:`) {
		t.Fatalf("spec = %s", got)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(got), &doc); err != nil {
		t.Fatal(err)
	}
	schema := loadSchema(t, "session.schema.json")
	delete(schema["properties"].(map[string]any)["spec_version"].(map[string]any), "anyOf")
	shape(t, "spec", schema, doc)
}

// A caller's spec 1.1 is refused under a launcher whose provider claims 1.0.
func TestCheckSpec_A11SpecNeedsTheClaim(t *testing.T) {
	sp, err := newRunner(t, func(c *Config) { c.ContractVersion = "1.1" }).buildSpec(packSession(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := newRunner(t, nil).checkSpec(sp); err == nil {
		t.Error("a 1.0 launcher took a spec 1.1")
	}
}

func TestRender_ThePackIsLoadedOnlyForAProviderThatClaimsIt(t *testing.T) {
	cfg := renderCfg()
	for _, pack := range []bool{false, true} {
		cfg.PackInput = pack
		out, err := RenderTemplate(cfg, "triage", "sha256:"+strings.Repeat("0", 64), nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(out), "LoadCredential=pack:"+DefaultInputRoot+"/%i/in/pack\n"); got != pack {
			t.Errorf("pack input %v: the template loads it: %v", pack, got)
		}
	}
	if slices.Contains(InputNames, CredentialPack) {
		t.Error("every run would load the pack")
	}
}

func TestNew_ContractVersion(t *testing.T) {
	cfg := newRunner(t, nil).cfg
	cfg.ContractVersion = "1.2"
	if _, err := New(cfg); err == nil {
		t.Error("contract 1.2 was accepted")
	}
}

func TestParseStream_TheEndSaysWhetherAReportWasWritten(t *testing.T) {
	for said, ok := range map[string]bool{`"written"`: true, `"none"`: true, `"applied"`: false, `true`: false} {
		_, why := parseStream([]byte(`{"type":"end","turns":1,"report":`+said+`}`), DefaultMaxUsageBytes)
		if (why == "") != ok {
			t.Errorf("end.report %s: %q", said, why)
		}
	}
}
