// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/prompt"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// A run's record names the memory index its prompt carried, or why it carried none, and the
// controller counts the second.
func TestScheduler_RecordsTheMemoryIndexAndCountsALeftOutOne(t *testing.T) {
	golden, err := os.ReadFile("../../../tests/agent/fixtures/memory_index/profile-reader.json")
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(golden), `"profile_digest":"`)
	if !ok {
		t.Fatal("no profile_digest in the golden file")
	}
	digest, _, _ := strings.Cut(after, `"`)
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	prompt.IndexTrustAbove = filepath.Dir(root)
	t.Cleanup(func() { prompt.IndexTrustAbove = "" })
	file := filepath.Join(root, "profile-reader.json")
	if err := os.WriteFile(file, golden, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	body := "local_only: true\nprompt_context:\n  memory_index: {profile: \"profile:reader\", digest: \"" + digest +
		"\", ceiling: red, max_bytes: 25000, max_entries: 200}\n"
	r := newRig(t, rigOptions{profiles: map[string]string{defaultProfile: body}, tweak: func(c *Config) {
		c.MemoryIndexDir, c.MemoryIndexUID = root, os.Getuid()
	}})
	r.submit("run-1", defaultProfile)
	r.tick()
	j := r.job("run-1")
	if !strings.HasPrefix(j.MemoryIndexDigest, "sha256:") || len(j.MemoryBlockSHA256) != 64 || j.MemoryIndexNotice != "" {
		t.Errorf("carried: %q %q %q", j.MemoryIndexDigest, j.MemoryBlockSHA256, j.MemoryIndexNotice)
	}
	if n := len(r.sch.Counters().MemoryIndexLeftOut); n != 0 {
		t.Errorf("counted %d", n)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	r.submit("run-2", defaultProfile)
	r.tick()
	j = r.job("run-2")
	if j.MemoryIndexDigest != "" || j.MemoryBlockSHA256 != "" || j.MemoryIndexNotice != "missing" {
		t.Errorf("left out: %q %q %q", j.MemoryIndexDigest, j.MemoryBlockSHA256, j.MemoryIndexNotice)
	}
	if got := r.sch.Counters().MemoryIndexLeftOut[MemoryLeftOut{defaultProfile, "missing"}]; got != 1 {
		t.Errorf("counted %d", got)
	}
	// a job admitted again: its record follows the prompt built now, not the first one
	r.submit("run-3", defaultProfile)
	if err := r.st.UpdatePromptProvenance("run-3", store.PromptProvenance{SHA256: "first", Bytes: 1}); err != nil {
		t.Fatal(err)
	}
	if err := r.st.UpdateMemoryProvenance("run-3", "sha256:first", "first", ""); err != nil {
		t.Fatal(err)
	}
	r.tick()
	j = r.job("run-3")
	if j.MemoryIndexDigest != "" || j.MemoryBlockSHA256 != "" || j.MemoryIndexNotice != "missing" || j.PromptSHA256 != "first" {
		t.Errorf("redispatched: %q %q %q %q", j.MemoryIndexDigest, j.MemoryBlockSHA256, j.MemoryIndexNotice, j.PromptSHA256)
	}
}
