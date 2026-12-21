// SPDX-License-Identifier: Apache-2.0

package prompt

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

const keyringBody = `schema_version: 1
agent_key: hunter
lane: shadow
profile_id: hunter-v1
toolset: lake-read
local_only: true
mcp_servers:
- name: lake-read
  kind: lake-read
  tools: [query]
lake: {schemas: [soc], tables: [], max_rows: 500, timeout_s: 60}
vault: {findings_prefix: "agents/findings/hunter-shadow/", readable: [], writable: []}
repo: {files: [], prefixes: []}
cannot: ["no shell"]
systems: [lake]
human_text: |-
  KEY RING for hunter (shadow lane).
  - lake-read: query.
`

func keyringDir(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "hunter.shadow.yaml"), body, 0o644)
	return dir
}

func TestLoadKeyring(t *testing.T) {
	got, err := LoadKeyring(keyringDir(t, keyringBody), "hunter", "shadow")
	if err != nil || got != "KEY RING for hunter (shadow lane).\n- lake-read: query." {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestLoadKeyring_Strict(t *testing.T) {
	bad := map[string]string{
		"unknown key":    keyringBody + "extra: 1\n",
		"nested unknown": strings.Replace(keyringBody, "max_rows: 500,", "max_rows: 500, nope: 1,", 1),
		"version":        strings.Replace(keyringBody, "schema_version: 1", "schema_version: 2", 1),
		"wrong agent":    strings.Replace(keyringBody, "agent_key: hunter", "agent_key: other", 1),
		"wrong lane":     strings.Replace(keyringBody, "lane: shadow", "lane: real", 1),
		"no text":        strings.Replace(keyringBody, "human_text: |-\n  KEY RING for hunter (shadow lane).\n  - lake-read: query.\n", "human_text: ''\n", 1),
		"control char":   strings.Replace(keyringBody, "- lake-read: query.", "- lake-read: \\u0007query.", 1),
		"two documents":  keyringBody + "---\n" + keyringBody,
		"not yaml":       "{{{",
	}
	bad["control char"] = strings.Replace(keyringBody, "human_text: |-", "human_text: \"KEY\\u0007RING\"\nx: |-", 1)
	for name, body := range bad {
		if _, err := LoadKeyring(keyringDir(t, body), "hunter", "shadow"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	dir := keyringDir(t, keyringBody)
	for _, c := range [][2]string{{"../hunter", "shadow"}, {"Hunter", "shadow"}, {"hunter", "other"}, {"missing", "shadow"}} {
		if _, err := LoadKeyring(dir, c[0], c[1]); err == nil {
			t.Errorf("%v: accepted", c)
		}
	}
	// a link is refused, never followed
	if err := os.Symlink(filepath.Join(dir, "hunter.shadow.yaml"), filepath.Join(dir, "linked.shadow.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyring(dir, "linked", "shadow"); err == nil {
		t.Error("a symbolic link was read")
	}
	// too large
	big := strings.Replace(keyringBody, "human_text: |-", "human_text: |-\n  "+strings.Repeat("x", maxHumanTextBytes+1), 1)
	if _, err := LoadKeyring(keyringDir(t, big), "hunter", "shadow"); err == nil {
		t.Error("an oversized human_text was accepted")
	}
}

func TestBuild_KeyringBlockSitsBetweenTaskAndRegisters(t *testing.T) {
	p := profile.Profile{ID: "hunter-v1", AgentKey: "hunter"}
	in := Input{Profile: p, Index: registers(t), Task: matchingTask, KeyringDir: keyringDir(t, keyringBody), Contracts: []string{"[contract] c"}}
	out := build(t, in)
	task, kr, reg, con := strings.Index(out, matchingTask), strings.Index(out, "[key-ring] KEY RING for hunter"), strings.Index(out, "[dispatch-context]"), strings.Index(out, "[contract]")
	if !(task == 0 && task < kr && kr < reg && reg < con) {
		t.Fatalf("order task=%d key-ring=%d dispatch-context=%d contract=%d:\n%s", task, kr, reg, con, out)
	}
	_, meta, err := Build(context.Background(), withLane(in))
	if err != nil || !meta.Keyring {
		t.Errorf("meta = %+v, %v", meta, err)
	}
}

func withLane(in Input) Input {
	in.Lane = runner.LaneShadow
	if in.Contracts == nil {
		in.Contracts = []string{}
	}
	return in
}

func TestBuild_MissingOrInvalidKeyringLeavesTheBlockOutAndLogs(t *testing.T) {
	p := profile.Profile{ID: "other-v1", AgentKey: "other"}
	for name, dir := range map[string]string{"missing": keyringDir(t, keyringBody), "invalid": keyringDir(t, "{{{")} {
		var logs []string
		in := withLane(Input{Profile: p, Task: "task", KeyringDir: dir, Logf: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }})
		if name == "invalid" {
			in.Profile = profile.Profile{ID: "hunter-v1", AgentKey: "hunter"}
		}
		out, meta, err := Build(context.Background(), in)
		if err != nil || out != "task" || meta.Keyring {
			t.Errorf("%s: %q %+v %v", name, out, meta, err)
		}
		if len(logs) != 1 || !strings.Contains(logs[0], "no key-ring block") {
			t.Errorf("%s: logs = %v", name, logs)
		}
	}
	// not set: nothing, no log
	out := build(t, Input{Profile: p, Task: "task"})
	if out != "task" {
		t.Errorf("out = %q", out)
	}
}

func TestBuild_FullRunbooksAndMeta(t *testing.T) {
	p := profile.Profile{ID: "hunter-v1", AgentKey: "hunter"}
	in := Input{Profile: p, Index: registers(t), Task: "The certificate expired on the edge proxy.", FullRunbooks: 2}
	out, meta, err := Build(context.Background(), withLane(in))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "      1. Run the renewal job") || !strings.Contains(out, "verify: the output ends with") || len(meta.FullRunbookUIDs) != 1 {
		t.Errorf("full runbook missing: %+v\n%s", meta, out)
	}
	in.FullRunbooks = 0
	out, meta, _ = Build(context.Background(), withLane(in))
	if strings.Contains(out, "Steps:") || len(meta.FullRunbookUIDs) != 0 || len(meta.RunbookUIDs) != 1 {
		t.Errorf("summary only expected: %+v", meta)
	}
}

func TestBuild_SystemsSelectRecordsAndMetaSaysSo(t *testing.T) {
	p := profile.Profile{ID: "hunter-v1", AgentKey: "hunter"}
	in := Input{Profile: p, Index: registers(t), Task: "nothing the registers key on", Systems: []string{"tls"}}
	_, meta, err := Build(context.Background(), withLane(in))
	if err != nil || len(meta.LessonUIDs) == 0 || len(meta.SystemUIDs) == 0 {
		t.Fatalf("meta = %+v, %v", meta, err)
	}
	in.Systems = nil
	_, meta, _ = Build(context.Background(), withLane(in))
	if len(meta.LessonUIDs) != 0 || len(meta.SystemUIDs) != 0 {
		t.Errorf("without systems: %+v", meta)
	}
}

// Over the bound, full runbooks drop back to summaries before the prompt fails.
func TestBuild_DropsFullRunbooksBeforeFailing(t *testing.T) {
	p := profile.Profile{ID: "hunter-v1", AgentKey: "hunter"}
	base := "The certificate expired on the edge proxy. "
	in := withLane(Input{Profile: p, Index: registers(t), Task: base})
	_, summary, err := Build(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	// pad the task so the summary-only prompt just fits and the one with steps does not
	in.Task = base + strings.Repeat("z", MaxPromptBytes-summary.Bytes)
	in.FullRunbooks = 0
	if _, m, err := Build(context.Background(), in); err != nil || m.Bytes != MaxPromptBytes {
		t.Fatalf("summary-only prompt: %d, %v", m.Bytes, err)
	}
	var logs []string
	in.FullRunbooks = 2
	in.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	out, m, err := Build(context.Background(), in)
	if err != nil || len(out) != MaxPromptBytes || len(m.FullRunbookUIDs) != 0 || len(m.RunbookUIDs) != 1 || strings.Contains(out, "Steps:") {
		t.Fatalf("expected summaries: %d %+v %v", len(out), m, err)
	}
	if len(logs) != 1 {
		t.Errorf("logs = %v", logs)
	}
	// and a prompt over the bound with nothing left to drop still fails
	in.Task += "zz"
	if _, _, err := Build(context.Background(), in); err == nil {
		t.Error("an oversize prompt was built")
	}
}
