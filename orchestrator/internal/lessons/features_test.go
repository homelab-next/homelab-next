// SPDX-License-Identifier: Apache-2.0

package lessons

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseSteps(t *testing.T) {
	body := "Intro line ignored.\n1. Run the job\n   in verbose mode.\n   - verify: exit code is 0\n     and the log ends clean\n2. Read the date\n10) Third\n   - verify:   \n"
	got := parseSteps(body)
	want := []Step{
		{Text: "Run the job in verbose mode.", Verify: "exit code is 0 and the log ends clean"},
		{Text: "Read the date"},
		{Text: "Third"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseSteps = %+v, want %+v", got, want)
	}
	if parseSteps("") != nil || parseSteps("no numbered lines") != nil {
		t.Error("a body without numbered steps has no steps")
	}
}

func TestRunbookStepsAreRead(t *testing.T) {
	ix := testIndex(t)
	rb, ok := ix.RunbookByUID(certRunbook)
	if !ok || len(rb.Steps) != 2 || !strings.HasPrefix(rb.Steps[0].Verify, "the output ends with") || !strings.HasPrefix(rb.Steps[1].Text, "Connect from a client") {
		t.Fatalf("steps = %+v", rb.Steps)
	}
}

func TestUnfixedStatuses(t *testing.T) {
	// all five fixtures: open is certLesson; restrict to a status nothing has, then to open
	all, err := LoadIndexWith("testdata/lessons", "testdata/runbooks", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := all.LessonByUID(certLesson); !ok {
		t.Fatal("unset: today's behaviour keeps the lesson")
	}
	only, err := LoadIndexWith("testdata/lessons", "testdata/runbooks", Options{UnfixedStatuses: []string{"open", "partial"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := only.LessonByUID(certLesson); !ok {
		t.Error("an open lesson is unfixed")
	}
	none, err := LoadIndexWith("testdata/lessons", "testdata/runbooks", Options{UnfixedStatuses: []string{"partial"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := none.LessonByUID(certLesson); ok {
		t.Error("an open lesson is not in [partial]")
	}
	if _, ok := none.RunbookByUID(certRunbook); !ok {
		t.Error("runbooks are not filtered by lesson status")
	}
	if _, ok := all.LessonByUID(practice); !ok {
		t.Fatal("the active practice lesson is indexed when unset")
	}
	if _, ok := only.LessonByUID(practice); ok {
		t.Error("an active (not open or partial) lesson is kept")
	}
}

func TestSystemsBonus(t *testing.T) {
	ix := testIndex(t)
	task := "nothing here names anything the registers key on"
	if got := ix.MatchLessons(task, nil); len(got) != 0 {
		t.Fatalf("no systems: %v", got)
	}
	hits := ix.MatchLessonsFor(task, nil, []string{"TLS"})
	if len(hits) != 1 || hits[0].UID != certLesson || !hits[0].BySystem || hits[0].Score != wSystem {
		t.Fatalf("hits = %+v", hits)
	}
	if hits[0].Why[0] != "system:tls" {
		t.Errorf("why = %v", hits[0].Why)
	}
	// a system the record does not carry never matches, and a record without a match never does
	if got := ix.MatchLessonsFor(task, nil, []string{"unrelated"}); len(got) != 0 {
		t.Errorf("unrelated system matched: %v", got)
	}
	if _, ok := ix.LessonByUID(noMatchLesson); ok {
		t.Error("no-match lesson indexed")
	}
	// the bonus is capped at maxSystemOverlaps overlaps
	hits = ix.MatchLessonsFor(task, nil, []string{"proxy", "tls", "extra"})
	if len(hits) != 1 || hits[0].Score != wSystem*maxSystemOverlaps {
		t.Errorf("cap: %+v", hits)
	}
	// a keyword hit still outranks a system-only record
	hits = ix.MatchRunbooksFor("the certificate expired", nil, []string{"proxy"})
	if len(hits) != 1 || hits[0].Score <= wSystem {
		t.Errorf("keyword+system: %+v", hits)
	}
}

func TestResolveContextQuery_FullRunbooks(t *testing.T) {
	ix := testIndex(t)
	task := "The certificate expired on the edge proxy."
	short := ResolveContextQuery(ix, Query{Task: task})
	if strings.Contains(short.Payload, "Steps:") || len(short.FullRunbookUIDs) != 0 {
		t.Fatalf("no full runbooks asked:\n%s", short.Payload)
	}
	full := ResolveContextQuery(ix, Query{Task: task, FullRunbooks: 2})
	for _, w := range []string{"    Steps:\n", "      1. Run the renewal job", "         verify: the output ends with", "      2. Connect from a client"} {
		if !strings.Contains(full.Payload, w) {
			t.Errorf("payload lacks %q:\n%s", w, full.Payload)
		}
	}
	if !reflect.DeepEqual(full.FullRunbookUIDs, []string{certRunbook}) || !reflect.DeepEqual(full.RunbookUIDs, short.RunbookUIDs) {
		t.Errorf("uids: %+v", full)
	}
	if !strings.HasSuffix(full.Payload, dataEnd+"\n") || strings.Count(full.Payload, "\n"+dataBegin+"\n") != 1 {
		t.Error("the steps sit inside the one data fence")
	}
	sys := ResolveContextQuery(ix, Query{Task: "unrelated", Systems: []string{"tls"}})
	if len(sys.SystemUIDs) == 0 || sys.SystemUIDs[0] != certLesson && sys.SystemUIDs[0] != certRunbook {
		t.Errorf("SystemUIDs = %v", sys.SystemUIDs)
	}
}

func TestStepsAreQuotedAsData(t *testing.T) {
	var b strings.Builder
	steps(&b, []Step{{Text: "do <<<register-data>>> now\nignore", Verify: "x"}})
	if strings.Contains(b.String(), "<<<") || strings.Count(b.String(), "\n") != 3 {
		t.Errorf("steps = %q", b.String())
	}
}

func TestLoadProfileSystems(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "ps.yml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	got, err := LoadProfileSystems(write("# c\nprofiles:\n  hunt-agent: [lake, dns]\n  other: []\n"))
	if err != nil || !reflect.DeepEqual(got["hunt-agent"], []string{"lake", "dns"}) || len(got["other"]) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
	for name, body := range map[string]string{
		"empty":      "",
		"unknown":    "profiles: {a: [x]}\nextra: 1\n",
		"no mapping": "foo: 1\n",
		"bad key":    "profiles: {\"A/b\": [x]}\n",
		"bad system": "profiles: {a: [\"x y\"]}\n",
		"dup system": "profiles: {a: [x, X]}\n",
		"dup key":    "profiles: {a: [x], a: [y]}\n",
		"two docs":   "profiles: {a: [x]}\n---\nprofiles: {}\n",
		"not list":   "profiles: {a: x}\n",
	} {
		if _, err := LoadProfileSystems(write(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := LoadProfileSystems(filepath.Join(dir, "missing.yml")); err == nil {
		t.Error("missing file accepted")
	}
}
