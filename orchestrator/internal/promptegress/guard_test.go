// SPDX-License-Identifier: Apache-2.0

package promptegress

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSettingsThatCannotBeUsedAreRefused(t *testing.T) {
	for _, bad := range []string{``, `[]`, `null`, `{"mode":"off"}`, `{"mode":null}`, `{"mdoe":"observe"}`,
		`{"Mode":"observe"}`, `{"max_bytes":0}`, `{"max_bytes":"1"}`, `{"raw_log_max_share":2}`, `{"hold_dir":"relative"}`,
		`{"operator_uids":[-1]}`, `{"allow":[""]}`, `{"denylist":[""]}`, `{"denylist_file":"/no/such/file"}`,
		`{"denylist":["re:secretword\\b"]}`, `{} {}`} {
		s, err := Parse([]byte(bad))
		if err == nil {
			t.Errorf("accepted %s: %+v", bad, s)
		} else if strings.Contains(err.Error(), "secretword") {
			t.Errorf("a deny-list term in an error: %v", err)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Error("an absent settings file loaded")
	}
	s, err := Parse([]byte(`{"mode":"observe","max_bytes":10,"hold_dir":"/h","release_dir":"/r","operator_uids":[0]}`))
	if err != nil || s.Mode != ModeObserve || s.MaxBytes != 10 || !s.Releases() {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestCheckFailsClosed(t *testing.T) {
	done, cancel := context.WithCancel(context.Background())
	cancel()
	if v := Check(done, []byte("plain"), Default()); v.Verdict != Refused || v.Classes[Error] != 1 || v.Releasable {
		t.Fatalf("%+v", v)
	}
}

func TestAReleaseCountsOnlyAsAnOperatorWroteIt(t *testing.T) {
	s := Default()
	s.HoldDir, s.ReleaseDir, s.OperatorUIDs = t.TempDir(), t.TempDir(), []int{os.Getuid()}
	sum := sha256.Sum256([]byte("doc"))
	sha, id := hex.EncodeToString(sum[:]), strings.Repeat("c", 32)
	path := filepath.Join(s.ReleaseDir, sha+".json")
	write := func(mode os.FileMode, body map[string]any) {
		t.Helper()
		_ = os.Remove(path)
		data, _ := json.Marshal(body)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	good := map[string]any{"release_id": id, "sha256": sha, "by": "op", "made": "2026-01-02T03:04:05Z"}
	expect := func(want string) {
		t.Helper()
		if r, ignored := s.Find(sha); r != nil || ignored != want {
			t.Fatalf("want %q, got %v %q", want, r, ignored)
		}
	}
	if r, ignored := s.Find(sha); r != nil || ignored != "" {
		t.Fatalf("a release out of nothing: %v %q", r, ignored)
	}
	write(0o660, good)
	expect("writable")
	write(0o600, map[string]any{"release_id": id, "sha256": strings.Repeat("0", 64), "by": "op", "made": "x"})
	expect("content")
	write(0o600, good)
	s.OperatorUIDs = []int{os.Getuid() + 1}
	expect("owner")
	s.OperatorUIDs = []int{os.Getuid()}
	other := path + ".real"
	if err := os.Rename(path, other); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, path); err != nil {
		t.Fatal(err)
	}
	expect("not-a-file")
	write(0o600, good)
	r, ignored := s.Find(sha)
	if r == nil || ignored != "" || !r.Spend() || r.Spend() {
		t.Fatalf("one use: %v %q", r, ignored)
	}
	expect("spent")
	s.ReleaseDir = ""
	if r, _ := s.Find(sha); r != nil || s.Releases() {
		t.Fatal("a release without a release folder")
	}
}

func TestHoldKeepsTheNewestAndCountsTheRest(t *testing.T) {
	s := Default()
	s.HoldDir, s.HoldMaxItems = t.TempDir(), 2
	for i := range 5 {
		if !s.Hold([]byte("doc "+strconv.Itoa(i)), []string{"token"}) {
			t.Fatal("not held")
		}
	}
	entries, _ := os.ReadDir(s.HoldDir)
	held := 0
	for _, e := range entries {
		if digestRE.MatchString(e.Name()) {
			held++
			if info, _ := e.Info(); info.Mode().Perm() != 0o600 {
				t.Errorf("mode %v", info.Mode())
			}
		}
	}
	dropped, _ := os.ReadFile(filepath.Join(s.HoldDir, droppedFile))
	if held != 2 || string(dropped) != "3" {
		t.Fatalf("held %d dropped %q", held, dropped)
	}
	s.HoldDir = filepath.Join(s.HoldDir, "absent")
	if s.Hold([]byte("x"), nil) {
		t.Fatal("held in a folder that is not there")
	}
}
