// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/grants"
	"github.com/homelab-next/homelab-next/orchestrator/internal/prompt"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner/runnertest"
)

const goldenRunID = "0123456789abcdef0123456789abcdef"

// goldenDispatch is what one dispatch of an opted-out profile leaves behind: the session the
// runner got and the job row's columns.
type goldenDispatch struct {
	Prompt   string            `json:"prompt"`
	Toolsets []string          `json:"toolsets"`
	Servers  any               `json:"servers"`
	Columns  map[string]string `json:"columns"`
}

// goldenRig is a controller whose profile has every block the pack is told of: a key ring, a
// memory index and grants. extra goes into the profile.
func goldenRig(t *testing.T, extra string, tweak func(*Config)) *rig {
	t.Helper()
	golden, err := os.ReadFile("../../../tests/agent/fixtures/memory_index/profile-reader.json")
	if err != nil {
		t.Fatal(err)
	}
	_, after, _ := strings.Cut(string(golden), `"profile_digest":"`)
	digest, _, _ := strings.Cut(after, `"`)
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	prompt.IndexTrustAbove = filepath.Dir(root)
	t.Cleanup(func() { prompt.IndexTrustAbove = "" })
	write := func(name, body string) string {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("profile-reader.json", string(golden))
	write("watcher.real.yaml", `schema_version: 1
agent_key: watcher
lane: real
profile_id: watcher-v1
toolset: notes
local_only: true
mcp_servers:
- name: notes
  kind: notes
  tools: [query]
lake: {schemas: [soc], tables: [], max_rows: 500, timeout_s: 60}
vault: {findings_prefix: "agents/findings/watcher/", readable: [], writable: []}
repo: {files: [], prefixes: []}
cannot: ["no shell"]
systems: [lake]
human_text: |
  You hold the notes server.
`)
	cat, err := grants.LoadCatalog(write("catalog.yaml", "kinds:\n  notes:\n    command: /usr/bin/notes-mcp\n    args: [--ro]\n    tools: [query]\n"), testZones)
	if err != nil {
		t.Fatal(err)
	}
	body := "local_only: true\nprompt_context:\n  memory_index: {profile: \"profile:reader\", digest: \"" + digest +
		"\", ceiling: red, max_bytes: 25000, max_entries: 200}\n" + extra +
		"grants:\n  real:\n  - {name: notes, kind: notes}\n  shadow:\n  - {name: notes, kind: notes}\n"
	return newRig(t, rigOptions{profiles: map[string]string{defaultProfile: body}, tweak: func(c *Config) {
		c.Contracts = nil
		c.MemoryIndexDir, c.MemoryIndexUID = root, os.Getuid()
		c.KeyringDir = root
		c.Grants = cat
		if tweak != nil {
			tweak(c)
		}
	}})
}

// columns reads the job's row as text, its run id as RUN; times and the random trace are left out.
func columns(t *testing.T, path, runID string) map[string]string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT * FROM jobs WHERE run_id = ?`, runID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	names, err := rows.Columns()
	if err != nil || !rows.Next() {
		t.Fatalf("no row: %v", err)
	}
	vals := make([]sql.NullString, len(names))
	ptrs := make([]any, len(names))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for i, n := range names {
		switch n {
		case "created_at", "started_at", "finished_at", "deadline", "trace_id":
			continue
		}
		out[n] = "NULL"
		if vals[i].Valid {
			out[n] = "=" + strings.ReplaceAll(vals[i].String, runID, "RUN")
		}
	}
	return out
}

func (r *rig) dispatched(t *testing.T) goldenDispatch {
	t.Helper()
	r.submit(goldenRunID, defaultProfile)
	r.tick()
	s := r.run.(*runnertest.Runner).Sessions()
	if len(s) != 1 {
		t.Fatalf("%d sessions, job %+v", len(s), r.job(goldenRunID))
	}
	return goldenDispatch{Prompt: s[0].Prompt, Toolsets: s[0].Toolsets, Servers: s[0].Servers, Columns: columns(t, r.path, goldenRunID)}
}

// checkGolden compares got with testdata/without_run_pack.json, which was written by the code
// before the run pack. Columns added since may only be NULL.
func checkGolden(t *testing.T, got goldenDispatch) {
	t.Helper()
	var want goldenDispatch
	raw, err := os.ReadFile(filepath.Join("testdata", "without_run_pack.json"))
	if err == nil {
		err = json.Unmarshal(raw, &want)
	}
	if err != nil && os.Getenv("PRINT_GOLDEN") == "" {
		t.Fatal(err)
	}
	for name, v := range got.Columns {
		if _, ok := want.Columns[name]; !ok && v == "NULL" && len(want.Columns) > 0 {
			delete(got.Columns, name)
		}
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(got); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("PRINT_GOLDEN") != "" {
		t.Logf("GOLDEN:%s:", base64.StdEncoding.EncodeToString(out.Bytes()))
		return
	}
	if out.String() != string(raw) {
		t.Errorf("what a dispatch leaves changed:\n%s", out.String())
	}
}

// Without the setting, the prompt, the session's toolsets and servers and the job row's existing
// columns are byte for byte what they were before the run pack.
func TestRunPack_WithoutTheSettingTheDispatchAndTheJobRowAreUnchanged(t *testing.T) {
	checkGolden(t, goldenRig(t, "", nil).dispatched(t))
}
