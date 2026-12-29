// SPDX-License-Identifier: Apache-2.0

package lessons

import (
	"os"
	"strings"
	"testing"
)

// The digest of a record file is the library's file_digest of the same file:
// testdata/record_digest.txt is read here and by tests/agent/test_agent_run_pack.py.
func TestDigest_IsTheSharedGoldenOfTheRecordFile(t *testing.T) {
	ix, err := LoadIndex("testdata/lessons", "testdata/runbooks")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/record_digest.txt")
	if err != nil {
		t.Fatal(err)
	}
	uid, want, ok := strings.Cut(strings.TrimSpace(string(raw)), " ")
	if !ok || ix.Digest(uid) != want {
		t.Errorf("Digest(%s) = %q, the golden %q", uid, ix.Digest(uid), want)
	}
	if got := ix.Digest("01a20000-0000-7000-8000-0000000000ff"); got != "" {
		t.Errorf("a uid that was not read has the digest %q", got)
	}
}
