// SPDX-License-Identifier: Apache-2.0

//go:build realhelper

package queue

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner/runnertest"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runpack"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// passFixture makes, with the helper's own test support, what a deploy fixes and one finished run
// "run-1" of the profile reader, session "s-1": its records, its activity and its memory. It
// prints the helper's options.
const passFixture = `
import json, pathlib, sys
from test_agent_run_pack import PassSite
site = PassSite(pathlib.Path(sys.argv[1]))
site.world.record(1, tool_output="output of the finished run")
site.world.files(1)
a = site.args
argv = ["--profile", a["profiles"][0]]
for name in ("policy", "lock", "registry", "state", "deny", "index_dir", "agents", "sources"):
    argv += ["--" + name.replace("_", "-"), a[name]]
print(json.dumps({"argv": argv, "records": a["records"]}))
`

// passHelper is ` + "`hnx agent run`" + ` for a test that is not root and whose one user plays both the
// operator and the runtime. The --sources file has to be root's, and the deny file one the runtime
// cannot write: this process, and only it, takes its own user for root and leaves the second check
// off, as the helper's own tests do. What a deploy runs keeps both. It runs at the fixture's time.
const passHelper = `
import os, pathlib, sys
from homelabnext.agent import memory, memory_index, run_pack
from test_agent_memory_pass import NOW
memory_index._TRUST_ABOVE = pathlib.Path(sys.argv[1]).parent
memory_index._ROOT_OWNERS = frozenset({0, os.geteuid()})
memory._CHECK_DENY_WRITABLE = False
run_pack.pack_run.__kwdefaults__["now"] = lambda: NOW
sys.exit(run_pack.main(sys.argv[2:], now=lambda: NOW))
`

// ADR-0068 step 5 asks for one run of a pass through the real Python helper.
// tests/agent/test_agent_run_pack.py starts this, with the build tag realhelper and the Python to
// run the helper with; an ordinary run does not have it.
func TestPass_EndToEndWithTheRealHelper(t *testing.T) {
	repo, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	python := os.Getenv("HNX_RUNPACK_PYTHON")
	if python == "" {
		t.Fatal("HNX_RUNPACK_PYTHON is not set: run from tests/agent/test_agent_run_pack.py")
	}
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(),
		"PYTHONPATH=" + repo + string(os.PathListSeparator) + filepath.Join(repo, "tests", "agent")}
	root := t.TempDir()
	setup := exec.Command(python, "-c", passFixture, root)
	setup.Env = env
	out, err := setup.Output()
	if err != nil {
		t.Fatalf("the fixture: %v %s", err, err.(*exec.ExitError).Stderr)
	}
	var made struct {
		Argv    []string
		Records string
	}
	if err := json.Unmarshal(out, &made); err != nil {
		t.Fatal(err)
	}
	argv := append([]string{python, "-c", passHelper, root, "pack"}, made.Argv...)
	logs := &logLines{}
	b := &runpack.Builder{RecordsDir: made.Records, RequestDir: filepath.Join(t.TempDir(), "requests"), Limit: time.Minute,
		Launch: runpack.Command(argv, made.Records, env), Logf: logs.logf}
	r := newRig(t, rigOptions{profiles: map[string]string{"reader": passProfile}, tweak: func(c *Config) {
		c.Packs, c.PackKeepDays = b, 36500 // the fixture's run is of a fixed date
	}})
	at := time.Date(2026, 1, 15, 10, 1, 0, 500e6, time.UTC)
	if err := r.st.CreateJob(&store.Job{RunID: "run-1", AgentKey: "reader", State: store.StateDone, SessionID: "s-1",
		CreatedAt: at, FinishedAt: &at, IdempotencyKey: "run-1"}); err != nil {
		t.Fatal(err)
	}
	if err := r.st.UpdatePackRecord("run-1", store.PackRecord{PackID: "sha256:" + strings.Repeat("0", 64), SHA256: "x", Bytes: 1}); err != nil {
		t.Fatal(err)
	}
	r.submitPass(passA, "reader")
	r.tick()
	j := r.job(passA)
	sessions := r.run.(*runnertest.Runner).Sessions()
	if j.State != store.StateDone || j.PackID == "" || len(sessions) != 1 {
		t.Fatalf("%d sessions, job = %+v, helper: %v", len(sessions), j, logs.all())
	}
	s := sessions[0]
	if !strings.Contains(s.Prompt, "output of the finished run") || !slices.Equal(s.Toolsets, []string{runner.NoTools}) || len(s.Servers) != 0 {
		t.Errorf("toolsets %v, servers %v, prompt:\n%s", s.Toolsets, s.Servers, s.Prompt)
	}
}
