// SPDX-License-Identifier: Apache-2.0

package prompt

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
)

const refFactsBody = `schema_version: 1
facts:
- {id: tls-renewal, audience: agents, systems: [tls], text: The edge proxy certificate renews at night.}
- {id: tls-chain, audience: agents, systems: [tls], text: The chain has two links.}
- {id: tls-operator, audience: seat, systems: [tls], text: The certificate expired text is for operator sessions only.}
- {id: tls-unmarked, systems: [tls], text: The certificate expired text with no audience mark.}
- {id: lake-only, audience: agents, systems: [lake], text: The certificate table is in the lake.}
`

func factsInput(t *testing.T, body string) Input {
	t.Helper()
	return withLane(Input{
		Profile: profile.Profile{ID: "hunter-v1", AgentKey: "hunter"}, Index: registers(t), Task: matchingTask, Systems: []string{"tls"},
		Contracts: []string{"[contract] c"}, ReferenceFactsFile: writeFile(t, filepath.Join(t.TempDir(), "facts.yml"), body, 0o600), MaxFacts: 12, MaxFactChars: 2500,
	})
}

// The rendered prompt carries the profile's facts after the register block, and a fact for another
// audience, an unmarked one or one about another system never appears in it, by id or by text.
func TestBuild_ReferenceFactsBlock(t *testing.T) {
	out, meta, err := Build(context.Background(), factsInput(t, refFactsBody))
	if err != nil {
		t.Fatal(err)
	}
	reg, facts, con := strings.Index(out, "[dispatch-context]"), strings.Index(out, "\n\n[reference-facts]"), strings.Index(out, "[contract]")
	if !(0 < reg && reg < facts && facts < con) {
		t.Fatalf("order dispatch-context=%d reference-facts=%d contract=%d:\n%s", reg, facts, con, out)
	}
	if !reflect.DeepEqual(meta.FactIDs, []string{"tls-renewal", "tls-chain"}) || meta.FactsNotice != "" || meta.Bytes != len(out) {
		t.Errorf("meta = %+v", meta)
	}
	for _, never := range []string{"tls-operator", "operator sessions", "tls-unmarked", "no audience mark", "lake-only", "in the lake"} {
		if strings.Contains(out, never) {
			t.Errorf("the prompt holds %q:\n%s", never, out)
		}
	}
}

// A profile's system without a fact comes before another fact about a system that has one, also when
// the task speaks of one system only. With too few places the profile's order decides; the record
// names what was carried, and there is no notice: facts were given.
func TestBuild_ReferenceFactsOnePerSystem(t *testing.T) {
	for name, c := range map[string]struct {
		max  int
		want []string
	}{
		"room for every system": {2, []string{"tls-expired", "lake-only"}},
		"room for one":          {1, []string{"tls-expired"}},
		"room for all":          {12, []string{"tls-expired", "lake-only", "tls-renewal", "tls-chain"}},
	} {
		in := factsInput(t, refFactsBody+"- {id: tls-expired, audience: agents, systems: [tls], text: An expired certificate stops the edge proxy.}\n")
		in.Systems, in.MaxFacts = []string{"tls", "lake"}, c.max
		out, meta, err := Build(context.Background(), in)
		if err != nil || meta.FactsNotice != "" {
			t.Fatalf("%s: %+v %v", name, meta, err)
		}
		if !reflect.DeepEqual(meta.FactIDs, c.want) {
			t.Errorf("%s: carried %v, want %v", name, meta.FactIDs, c.want)
		}
		if n := strings.Count(out, "\n- tls-") + strings.Count(out, "\n- lake-"); n != len(meta.FactIDs) {
			t.Errorf("%s: %d fact lines for %v", name, n, meta.FactIDs)
		}
	}
}

// No facts file, or a profile with no systems: the prompt is byte for byte what it was.
func TestBuild_NoReferenceFactsChangesNothing(t *testing.T) {
	in := factsInput(t, refFactsBody)
	file := in.ReferenceFactsFile
	in.ReferenceFactsFile = ""
	plain, meta, err := Build(context.Background(), in)
	if err != nil || strings.Contains(plain, "[reference-facts]") || meta.FactIDs != nil || meta.FactsNotice != "" {
		t.Fatalf("unset: %+v %v\n%s", meta, err, plain)
	}
	in.ReferenceFactsFile, in.Systems = file, nil
	none, meta, _ := Build(context.Background(), in)
	in.ReferenceFactsFile = ""
	if want, _, _ := Build(context.Background(), in); none != want || meta.FactsNotice != "" {
		t.Errorf("no systems: %+v\n%s", meta, none)
	}
}

// A file that is missing or broken leaves the block out; the run goes on and its record says why.
func TestBuild_UnusableReferenceFactsFile(t *testing.T) {
	want := func() string {
		in := factsInput(t, refFactsBody)
		in.ReferenceFactsFile = ""
		out, _, _ := Build(context.Background(), in)
		return out
	}()
	for name, edit := range map[string]func(*Input){
		"missing": func(in *Input) { in.ReferenceFactsFile += ".gone" },
		"broken":  func(in *Input) { writeFile(t, in.ReferenceFactsFile, "schema_version: 1\nfacts: {{{\n", 0o600) },
		"unknown key": func(in *Input) {
			writeFile(t, in.ReferenceFactsFile, refFactsBody+"x: 1\n", 0o600)
		},
	} {
		in := factsInput(t, refFactsBody)
		var logs []string
		in.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
		edit(&in)
		out, meta, err := Build(context.Background(), in)
		if err != nil || out != want || meta.FactIDs != nil {
			t.Errorf("%s: %+v %v", name, meta, err)
		}
		if !strings.HasPrefix(meta.FactsNotice, "no reference facts: ") || strings.Contains(meta.FactsNotice, "\n") || len([]rune(meta.FactsNotice)) > maxNoticeRunes {
			t.Errorf("%s: notice %q", name, meta.FactsNotice)
		}
		if len(logs) != 1 || !strings.Contains(logs[0], "hunter") {
			t.Errorf("%s: logs = %v", name, logs)
		}
	}
}

// Over the prompt's bound the facts go before anything else does, and the record says so.
func TestBuild_ReferenceFactsGoFirstOverTheBound(t *testing.T) {
	in := factsInput(t, refFactsBody)
	in.FullRunbooks = 2
	file := in.ReferenceFactsFile
	in.ReferenceFactsFile = ""
	_, without, err := Build(context.Background(), in)
	if err != nil || len(without.FullRunbookUIDs) == 0 {
		t.Fatalf("%+v %v", without, err)
	}
	in.Task += " " + strings.Repeat("z", MaxPromptBytes-without.Bytes-1)
	in.ReferenceFactsFile = file
	out, meta, err := Build(context.Background(), in)
	if err != nil || len(out) != MaxPromptBytes || strings.Contains(out, "[reference-facts]") || meta.FactIDs != nil ||
		len(meta.FullRunbookUIDs) != len(without.FullRunbookUIDs) || !strings.Contains(meta.FactsNotice, "bound") {
		t.Errorf("%d bytes, %+v, %v", len(out), meta, err)
	}
}
