// SPDX-License-Identifier: Apache-2.0

package runpack

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Whatever the helper stores, Pack gives either a notice of the closed list or a pack whose text
// has the digest the result names.
func FuzzStored(f *testing.F) {
	const id = "0123456789abcdef0123456789abcdef"
	ready := `{"run_id":"` + id + `","status":"ready","pack_id":"` + Digest("p") + `","prompt_sha256":"` + Digest("text") +
		`","prompt_bytes":4,"grants":{"toolsets":[],"servers":[]},"dispatch_sha256":"` + Digest("d") + `"}`
	f.Add([]byte(ready), []byte("text"), 0)
	f.Add([]byte(`{"run_id":"`+id+`","status":"failed","failure":"deferred"}`), []byte(""), ExitFailedResult)
	f.Add([]byte("{"), []byte("text"), 0)
	notices := []string{UnitFailed, Timeout, Deferred, Profile, DenyFile, Grants, OverBound, Mismatch}
	f.Fuzz(func(t *testing.T, result, text []byte, status int) {
		records := t.TempDir()
		b := &Builder{RecordsDir: records, RequestDir: t.TempDir(), Limit: time.Minute,
			Launch: func(context.Context, string, string) (int, error) {
				folder := filepath.Join(records, id)
				if err := os.Mkdir(folder, 0o700); err != nil {
					return 0, err
				}
				if err := os.WriteFile(filepath.Join(folder, resultFile), result, 0o600); err != nil {
					return 0, err
				}
				return status, os.WriteFile(filepath.Join(folder, promptFile), text, 0o600)
			}}
		pack, notice := b.Pack(context.Background(), Request{RunID: id, Dispatch: &Dispatch{Text: "d", SHA256: Digest("d")}})
		switch {
		case pack == nil && !slices.Contains(notices, notice):
			t.Fatalf("no pack and notice %q", notice)
		case pack != nil && (notice != "" || status != 0 || pack.Prompt != string(text) || pack.Prompt == ""):
			t.Fatalf("pack %q, notice %q, status %d", pack.Prompt, notice, status)
		}
	})
}

const testRun = "0123456789abcdef0123456789abcdef"

// helper builds a Builder whose helper stores text as a ready pack and exits 0.
func helper(t *testing.T, text string) *Builder {
	t.Helper()
	records := t.TempDir()
	return &Builder{RecordsDir: records, RequestDir: t.TempDir(), Limit: time.Minute,
		Launch: func(context.Context, string, string) (int, error) {
			folder := filepath.Join(records, testRun)
			if err := os.MkdirAll(folder, 0o700); err != nil {
				return 0, err
			}
			result := `{"run_id":"` + testRun + `","status":"ready","pack_id":"` + Digest("p") + `","prompt_sha256":"` +
				Digest(text) + `","grants":{"toolsets":[],"servers":[]}}`
			if err := os.WriteFile(filepath.Join(folder, resultFile), []byte(result), 0o600); err != nil {
				return 0, err
			}
			return 0, os.WriteFile(filepath.Join(folder, promptFile), []byte(text), 0o600)
		}}
}

func left(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// The request is gone once Pack returns, after a pack, after a failure and after a write that a
// full disk ended part way.
func TestRunPack_TheRequestIsRemoved(t *testing.T) {
	for name, set := range map[string]func(*Builder){
		"a pack":    func(*Builder) {},
		"a failure": func(b *Builder) { b.Launch = func(context.Context, string, string) (int, error) { return 1, nil } },
		"a full disk": func(b *Builder) {
			b.write = func(f *os.File, data []byte) error {
				_, _ = f.Write(data[:1])
				return errors.New("no space left on device")
			}
		},
	} {
		b := helper(t, "text")
		set(b)
		b.Pack(context.Background(), Request{RunID: testRun})
		if names := left(t, b.RequestDir); len(names) != 0 {
			t.Errorf("%s left %v", name, names)
		}
	}
}

// <, > and & reach the helper as themselves, and a request over what a unit takes as a
// credential starts nothing.
func TestRunPack_TheRequestIsNotEscapedAndBounded(t *testing.T) {
	b := helper(t, "text")
	var seen []byte
	started := 0
	launch := b.Launch
	b.Launch = func(ctx context.Context, id, path string) (int, error) {
		started++
		seen, _ = os.ReadFile(path)
		return launch(ctx, id, path)
	}
	b.Pack(context.Background(), Request{RunID: testRun, Dispatch: &Dispatch{Text: "a <b> & c"}})
	if !strings.Contains(string(seen), "a <b> & c") {
		t.Errorf("request = %s", seen)
	}
	pack, notice := b.Pack(context.Background(), Request{RunID: testRun, Dispatch: &Dispatch{Text: strings.Repeat("x", MaxRequestBytes)}})
	if pack != nil || notice != OverBound || started != 1 {
		t.Errorf("pack %v, notice %q, %d starts", pack, notice, started)
	}
}

// A prompt that is not UTF-8 is no pack, even with the digest the result names.
func TestRunPack_APromptThatIsNotUTF8IsRefused(t *testing.T) {
	for _, text := range []string{"bad \xff byte", ""} {
		if pack, notice := helper(t, text).Pack(context.Background(), Request{RunID: testRun}); pack != nil || notice != Mismatch {
			t.Errorf("%q: pack %v, notice %q", text, pack, notice)
		}
	}
}

// A cancelled run has neither a pack nor a notice; its own limit is still a timeout.
func TestRunPack_ACancelIsNotATimeout(t *testing.T) {
	b := helper(t, "text")
	ctx, cancel := context.WithCancel(context.Background())
	b.Launch = func(c context.Context, _, _ string) (int, error) { cancel(); <-c.Done(); return 0, c.Err() }
	if pack, notice := b.Pack(ctx, Request{RunID: testRun}); pack != nil || notice != "" {
		t.Errorf("cancelled: pack %v, notice %q", pack, notice)
	}
	b.Limit = 20 * time.Millisecond
	b.Launch = func(c context.Context, _, _ string) (int, error) { <-c.Done(); return 0, c.Err() }
	if _, notice := b.Pack(context.Background(), Request{RunID: testRun}); notice != Timeout {
		t.Errorf("limit: notice %q", notice)
	}
}

// The development launcher kills the helper's whole process group: a child of it does not live on.
func TestRunPack_TheCommandKillsItsProcessGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	// sh -c ignores the two arguments appended after the script
	launch := Command([]string{"/bin/sh", "-c", `sleep 30 & echo $! > "$0.tmp" && mv "$0.tmp" "$0"; wait`, pidFile}, "/unused", nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _, _ = launch(ctx, testRun, "/unused") }()
	var pid int
	for deadline := time.After(10 * time.Second); pid == 0; {
		if raw, err := os.ReadFile(pidFile); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
			continue
		}
		select {
		case <-deadline:
			t.Fatal("the helper did not start")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	<-done
	// gone, or a zombie nothing has reaped yet
	for deadline := time.After(10 * time.Second); ; {
		raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil || strings.Contains(string(raw), ") Z ") {
			return
		}
		select {
		case <-deadline:
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("the helper's child lives on")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
