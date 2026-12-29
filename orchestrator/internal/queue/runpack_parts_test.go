// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/lessons"
	"github.com/homelab-next/homelab-next/orchestrator/internal/prompt"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner/runnertest"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runpack"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// A profile with run_pack and without run_pack_parts sends the request it sent before the parts
// existed: testdata/request_without_parts.json was written by the code before them.
func TestRunPack_WithoutPartsTheRequestIsUnchanged(t *testing.T) {
	h := &scripted{}
	b := builder(t, h, 2*time.Second)
	var sent []byte
	launch := b.Launch
	b.Launch = func(ctx context.Context, runID, path string) (int, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return 0, err
		}
		sent = raw
		return launch(ctx, runID, path)
	}
	r := goldenRig(t, packOn, func(c *Config) { c.Packs = b })
	r.dispatched(t)
	got := strings.ReplaceAll(string(sent), r.job(goldenRunID).TraceID, "TRACE")
	path := filepath.Join("testdata", "request_without_parts.json")
	if os.Getenv("PRINT_GOLDEN") != "" {
		t.Logf("GOLDEN:%s:", got)
		return
	}
	want, err := os.ReadFile(path)
	if err != nil || got != string(want) {
		t.Errorf("the request changed (%v):\n%s", err, got)
	}
}

const partsOn = packOn + "  run_pack_parts: true\n"

// partsRun dispatches one job whose task matches the fixture registers and returns the session's
// prompt and the job's row.
func partsRun(t *testing.T, r *rig) (string, *store.Job) {
	t.Helper()
	j := &store.Job{RunID: goldenRunID, AgentKey: defaultProfile, Priority: 50, State: store.StateQueued,
		IdempotencyKey: "idem-parts", CreatedAt: time.Now().UTC(), TaskDescription: "The certificate expired and log rotation never ran."}
	if err := r.st.CreateJob(j); err != nil {
		t.Fatal(err)
	}
	r.tick()
	s := r.run.(*runnertest.Runner).Sessions()
	if len(s) != 1 {
		t.Fatalf("%d sessions, job %+v", len(s), r.job(goldenRunID))
	}
	return s[0].Prompt, r.job(goldenRunID)
}

func registerIndex(t *testing.T) *lessons.Index {
	t.Helper()
	ix, err := lessons.LoadIndex("../lessons/testdata/lessons", "../lessons/testdata/runbooks")
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

// With run_pack_parts the request's text is its parts joined by a blank line, and the items are
// the records the job's row names, each with its file's digest.
func TestRunPack_WithPartsTheRequestNamesEachRecordTheTextShows(t *testing.T) {
	ix := registerIndex(t)
	h := &scripted{}
	b := builder(t, h, 2*time.Second)
	r := goldenRig(t, partsOn, func(c *Config) { c.Packs, c.Lessons = b, ix })
	got, job := partsRun(t, r)
	if got != packText || len(h.requests) != 1 || h.requests[0].Dispatch == nil {
		t.Fatalf("prompt %q, requests %d", got, len(h.requests))
	}
	d := h.requests[0].Dispatch
	var names []string
	var items []prompt.Item
	rest := d.Text
	for i, p := range d.Parts {
		names = append(names, p.Name)
		if i > 0 {
			var ok bool
			if rest, ok = strings.CutPrefix(rest, "\n\n"); !ok {
				t.Fatalf("no blank line before %s", p.Name)
			}
		}
		if p.Bytes > len(rest) {
			t.Fatalf("%s is %d bytes and %d are left", p.Name, p.Bytes, len(rest))
		}
		rest = rest[p.Bytes:]
		items = append(items, p.Items...)
		if len(p.Items) > 0 && p.Name != "dispatch-2-registers" {
			t.Errorf("%s has items", p.Name)
		}
	}
	if rest != "" || d.SHA256 != runpack.Digest(d.Text) {
		t.Fatalf("text left over %q or the digest is not the text's", rest)
	}
	if want := []string{"dispatch-1-task", "dispatch-2-registers", "dispatch-6-rules"}; !slices.Equal(names, want) {
		t.Fatalf("parts = %v", names)
	}
	row := columns(t, r.path, job.RunID)
	var shown []string
	for _, column := range []string{"injected_lessons", "injected_runbooks"} {
		if list, ok := strings.CutPrefix(row[column], "="); ok {
			shown = append(shown, strings.Split(list, ",")...)
		}
	}
	if len(shown) == 0 || len(items) != len(shown) {
		t.Fatalf("items %v, the row's records %v", items, shown)
	}
	for i, it := range items {
		if it.UID != shown[i] || it.Digest != ix.Digest(it.UID) || it.Digest == "" {
			t.Errorf("item %d = %+v, want %s", i, it, shown[i])
		}
	}
}

// A run whose pack with parts cannot be built keeps the controller's own prompt: the text a
// profile without run_pack gets, in that order.
func TestRunPack_WithPartsTheFallbackIsTheControllersOwnPrompt(t *testing.T) {
	ix := registerIndex(t)
	own, _ := partsRun(t, goldenRig(t, "", func(c *Config) { c.Lessons = ix }))
	h := &scripted{}
	failed(runpack.Mismatch)(h)
	b := builder(t, h, 2*time.Second)
	got, job := partsRun(t, goldenRig(t, partsOn, func(c *Config) { c.Packs, c.Lessons = b, ix }))
	if got != own || job.PackNotice != runpack.Mismatch {
		t.Errorf("notice %q, prompt:\n%s\nwant:\n%s", job.PackNotice, got, own)
	}
}
