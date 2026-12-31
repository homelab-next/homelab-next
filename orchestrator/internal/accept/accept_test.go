// SPDX-License-Identifier: Apache-2.0

package accept

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The synthetic contract of the acceptance design: every kind, in both the short and the long shapes.
const contractYAML = `
schema_version: 1
agent_key: demo-monitor
system: demo
mode: shadow
shadow_from: "2026-01-01"
checks:
  - {id: finding-written, kind: finding, min: 1, max: 1}
  - {id: verdict-line, kind: answer_last_line, in: ["VERDICT: PAGE", "VERDICT: NO PAGE", "VERDICT: COULD NOT MEASURE"]}
  - {id: finding-fields, kind: front_matter, of: finding, required: [title, status], message: "the finding lacks its fields"}
  - id: finding-values
    kind: finding
    what: values stay in their sets
    count: 1
    required_front_matter: [title, status, escalate]
    values: {status: [clean, findings], escalate: [true, false]}
  - id: verdict-matches
    kind: consistency
    rules:
      - {when: {answer_last_line: "VERDICT: PAGE"}, require: {escalate: true}}
      - {when: {answer_last_line: "VERDICT: NO PAGE"}, require: {escalate: false}}
  - id: rows
    kind: front_matter
    list: rows
    min_items: 1
    item_fields: [name, last_ok, verdict]
    item_types: {name: string}
    verdict_one_of: [ok, stale]
    consistency: ["prose is documentation only"]
`

const goodFinding = `---
title: demo
status: findings
escalate: true
rows:
  - {name: a, last_ok: null, verdict: stale}
---
body
`

func mustParse(t *testing.T) *Contract {
	t.Helper()
	c, err := Parse([]byte(contractYAML))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func tree(t *testing.T, files map[string]string) (root string) {
	t.Helper()
	root = t.TempDir()
	dir := filepath.Join(root, "findings", "demo")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func eval(t *testing.T, root, answer string) Result {
	t.Helper()
	return mustParse(t).Evaluate(Input{TreeRoot: root, Prefix: "findings/demo/", Start: time.Now().Add(-time.Minute), Answer: answer})
}

func TestAcceptedRun(t *testing.T) {
	r := eval(t, tree(t, map[string]string{"f.md": goodFinding}), "work\nVERDICT: PAGE\n\n")
	if r.State != StateAccepted || r.Verdict != VerdictPage || len(r.Failed) != 0 {
		t.Fatalf("result = %+v", r)
	}
}

func TestRejects(t *testing.T) {
	for _, tc := range []struct {
		name    string
		files   map[string]string
		answer  string
		want    []string
		verdict string
	}{
		{"no finding", nil, "VERDICT: NO PAGE", []string{"finding-written", "finding-fields", "finding-values", "verdict-matches", "rows"}, VerdictNoPage},
		{"two findings", map[string]string{"a.md": goodFinding, "b.md": goodFinding}, "VERDICT: PAGE", []string{"finding-written", "finding-values"}, VerdictPage},
		{"verdict line has trailing words", map[string]string{"a.md": goodFinding}, "VERDICT: PAGE now", []string{"verdict-line"}, VerdictNone},
		{"verdict line not last", map[string]string{"a.md": goodFinding}, "VERDICT: PAGE\nthanks", []string{"verdict-line"}, VerdictNone},
		{"empty answer", map[string]string{"a.md": goodFinding}, "", []string{"verdict-line"}, VerdictNone},
		{"verdict disagrees with finding", map[string]string{"a.md": goodFinding}, "VERDICT: NO PAGE", []string{"verdict-matches"}, VerdictNoPage},
		{"no front matter", map[string]string{"a.md": "just text"}, "VERDICT: COULD NOT MEASURE", []string{"finding-fields", "finding-values", "rows"}, VerdictCouldNotMeasure},
		{"value out of set", map[string]string{"a.md": strings.Replace(goodFinding, "status: findings", "status: odd", 1)}, "VERDICT: PAGE", []string{"finding-values"}, VerdictPage},
		{"row verdict out of set", map[string]string{"a.md": strings.Replace(goodFinding, "verdict: stale", "verdict: weird", 1)}, "VERDICT: PAGE", []string{"rows"}, VerdictPage},
		{"row field missing", map[string]string{"a.md": strings.Replace(goodFinding, "name: a, ", "", 1)}, "VERDICT: PAGE", []string{"rows"}, VerdictPage},
		{"list absent", map[string]string{"a.md": "---\ntitle: t\nstatus: clean\nescalate: false\n---\n"}, "VERDICT: NO PAGE", []string{"rows"}, VerdictNoPage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := eval(t, tree(t, tc.files), tc.answer)
			if r.State != StateRejected || strings.Join(r.Failed, ",") != strings.Join(tc.want, ",") || r.Verdict != tc.verdict {
				t.Fatalf("state=%s failed=%v verdict=%s, want rejected %v %s", r.State, r.Failed, r.Verdict, tc.want, tc.verdict)
			}
		})
	}
}

func TestOldFindingDoesNotCount(t *testing.T) {
	root := tree(t, map[string]string{"old.md": goodFinding})
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(root, "findings/demo/old.md"), old, old); err != nil {
		t.Fatal(err)
	}
	if r := eval(t, root, "VERDICT: PAGE"); r.State != StateRejected {
		t.Fatalf("an older finding was counted: %+v", r)
	}
}

// A fault of the environment is unchecked, never a reject; an absent directory is a real zero.
func TestUncheckedNeverRejects(t *testing.T) {
	c := mustParse(t)
	for name, in := range map[string]Input{
		"no tree root": {Prefix: "findings/demo/"},
		"no prefix":    {TreeRoot: t.TempDir()},
		"root missing": {TreeRoot: filepath.Join(t.TempDir(), "gone"), Prefix: "findings/demo/"},
	} {
		in.Answer = "VERDICT: PAGE"
		in.Start = time.Now()
		r := c.Evaluate(in)
		if r.State != StateUnchecked || len(r.Failed) != 0 {
			t.Fatalf("%s: %+v", name, r)
		}
		// the answer check is still measured
		if r.Checks[1].Outcome != "pass" {
			t.Fatalf("%s: verdict-line = %+v", name, r.Checks[1])
		}
	}
	root := t.TempDir() // the prefix directory does not exist: nothing was written
	r := c.Evaluate(Input{TreeRoot: root, Prefix: "findings/demo/", Start: time.Now(), Answer: "VERDICT: PAGE"})
	if r.State != StateRejected {
		t.Fatalf("a missing findings directory is a zero count: %+v", r)
	}
}

func TestUnreadableDirectoryIsUnchecked(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any directory")
	}
	root := tree(t, map[string]string{"f.md": goodFinding})
	dir := filepath.Join(root, "findings", "demo")
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o755)
	r := eval(t, root, "VERDICT: PAGE")
	if r.State != StateUnchecked || len(r.Failed) != 0 {
		t.Fatalf("an unreadable directory = %+v", r)
	}
}

func TestSymlinkInPlaceOfDirectoryIsNotFollowed(t *testing.T) {
	root := t.TempDir()
	other := tree(t, map[string]string{"f.md": goodFinding})
	if err := os.MkdirAll(filepath.Join(root, "findings"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(other, "findings", "demo"), filepath.Join(root, "findings", "demo")); err != nil {
		t.Fatal(err)
	}
	if r := eval(t, root, "VERDICT: PAGE"); r.State != StateRejected {
		t.Fatalf("a link was followed: %+v", r)
	}
}

func TestRecordAndReason(t *testing.T) {
	c := mustParse(t)
	r := eval(t, tree(t, nil), "VERDICT: PAGE")
	rec, ok := DecodeRecord(r.Record().Encode())
	if !ok || rec.State != StateRejected || rec.Mode != ModeShadow || rec.Verdict != VerdictPage || len(rec.ChecksFailed) == 0 {
		t.Fatalf("record = %+v", rec)
	}
	reason := c.FailureReason(r)
	if !strings.HasPrefix(reason, "rejected: finding-written (") || !strings.Contains(reason, "the finding lacks its fields") {
		t.Fatalf("reason = %q", reason)
	}
	if _, ok := DecodeRecord(""); ok {
		t.Fatal("empty decoded")
	}
	if got := (Result{State: StateAccepted}).Record().Encode(); !strings.Contains(got, `"checks_failed":[]`) {
		t.Fatalf("encoded %s: a record always carries the list", got)
	}
}

func TestClosedSchema(t *testing.T) {
	base := "agent_key: demo-monitor\nmode: shadow\nchecks:\n"
	for name, doc := range map[string]string{
		"unknown top key":      "agent_key: a\nmode: shadow\nbogus: 1\nchecks:\n  - {id: x, kind: finding}\n",
		"unknown check key":    base + "  - {id: x, kind: finding, bogus: 1}\n",
		"key of another kind":  base + "  - {id: x, kind: finding, in: [a]}\n",
		"bad kind":             base + "  - {id: x, kind: judge}\n",
		"bad mode":             "agent_key: a\nmode: loud\nchecks:\n  - {id: x, kind: finding}\n",
		"bad id":               base + "  - {id: X_1, kind: finding}\n",
		"duplicate id":         base + "  - {id: x, kind: finding}\n  - {id: x, kind: finding}\n",
		"no checks":            "agent_key: a\nmode: shadow\nchecks: []\n",
		"in and one_of":        base + "  - {id: x, kind: answer_last_line, in: [a], one_of: [b]}\n",
		"min above max":        base + "  - {id: x, kind: finding, min: 3, max: 1}\n",
		"count and min":        base + "  - {id: x, kind: finding, count: 1, min: 1}\n",
		"message and what":     base + "  - {id: x, kind: finding, message: a, what: b}\n",
		"bad schema version":   "schema_version: 2\n" + base + "  - {id: x, kind: finding}\n",
		"prefix escapes":       base + "  - {id: x, kind: finding, path_prefix: ../out/}\n",
		"front matter mixed":   base + "  - {id: x, kind: front_matter, of: finding, required: [a], list: b, item_fields: [c]}\n",
		"front matter neither": base + "  - {id: x, kind: front_matter}\n",
		"rule without require": base + "  - {id: x, kind: consistency, rules: [{when: {answer_last_line: \"V\"}}]}\n",
		"two documents":        base + "  - {id: x, kind: finding}\n---\nagent_key: b\n",
		"multi-line message":   base + "  - {id: x, kind: finding, message: \"a\\nb\"}\n",
		"verdict set no field": base + "  - {id: x, kind: front_matter, list: l, item_fields: [a], verdict_one_of: [ok]}\n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("demo-monitor.yml", contractYAML)
	write("notes.txt", "ignored")
	m, err := Load(dir)
	if err != nil || m["demo-monitor"] == nil || len(m) != 1 {
		t.Fatalf("Load = %v, %v", m, err)
	}
	write("other.yml", contractYAML) // agent_key differs from the file name
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "does not match the file name") {
		t.Fatalf("a renamed contract was loaded: %v", err)
	}
	if _, err := Load(filepath.Join(dir, "none")); err == nil {
		t.Fatal("a missing directory was accepted")
	}
}

func TestVerdictTokens(t *testing.T) {
	for in, want := range map[string]string{
		"VERDICT: PAGE":                 VerdictPage,
		"x\nVERDICT: NO PAGE  \r\n\n":   VerdictNoPage,
		"VERDICT: COULD NOT MEASURE":    VerdictCouldNotMeasure,
		"verdict: page":                 VerdictNone,
		"VERDICT: PAGE\nVERDICT: MAYBE": VerdictNone,
		"":                              VerdictNone,
	} {
		if got := Verdict(in); got != want {
			t.Errorf("Verdict(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestDefaultMessages(t *testing.T) {
	for _, k := range []string{KindFinding, KindAnswerLastLine, KindFrontMatter, KindConsistency} {
		if (&Check{Kind: k}).Text() == "" || DefaultMessage(k) == "the check failed" {
			t.Errorf("no default message for %s", k)
		}
	}
}

// The long shape a site authors (count, path_prefix, required_front_matter, values, one_of, rules,
// list rows) loads as it is and measures a good run.
func TestLongShapeContract(t *testing.T) {
	m, err := Load("testdata")
	if err != nil {
		t.Fatal(err)
	}
	c := m["demo-backup-monitor"]
	if c == nil || len(c.Checks) != 4 || c.Mode != ModeShadow {
		t.Fatalf("contract = %+v", c)
	}
	root := t.TempDir()
	dir := filepath.Join(root, "agents/findings/backup")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	finding := "---\ntitle: t\nstatus: findings\nseverity: critical\nescalate: true\nguests:\n" +
		"  - {name: g1, last_ok: null, age_h: null, verdict: never}\n  - {name: g2, last_ok: \"2026-01-01T00:00:00Z\", age_h: 3, verdict: ok}\n---\n"
	if err := os.WriteFile(filepath.Join(dir, "f.md"), []byte(finding), 0o644); err != nil {
		t.Fatal(err)
	}
	in := Input{TreeRoot: root, Prefix: "agents/findings/backup/", Start: time.Now().Add(-time.Minute), Answer: "VERDICT: PAGE"}
	if r := c.Evaluate(in); r.State != StateAccepted {
		t.Fatalf("good run = %+v", r)
	}
	in.Answer = "VERDICT: NO PAGE"
	if r := c.Evaluate(in); r.State != StateRejected || strings.Join(r.Failed, ",") != "verdict-matches-finding" {
		t.Fatalf("disagreeing run = %+v", r)
	}
}

const rowRuleContract = `
agent_key: demo-rows
mode: enforce
checks:
  - id: rows
    kind: front_matter
    list: rows
    min_items: 1
    item_fields: [state, verdict, measured_at, last_ok, age_h]
    row_rules:
      - {id: measured-when-ok-or-bad, when: {field: state, in: [ok, bad]}, require: {field: measured_at, not_null: true}}
      - {id: not-measured-never-ok, when: {field: state, in: [not_measured]}, require: {field: verdict, not_in: [pass, ok]}, message: "not measured cannot pass"}
      - {id: age-with-last-ok, iff_null: [age_h, last_ok]}
      - {id: ok-has-last-ok, when: {field: state, in: [ok]}, require: {field: last_ok, not_null: true}}
      - {id: never-has-no-last-ok, when: {field: state, in: [never, unprotected]}, require: {field: last_ok, null: true}}
`

func rowEval(t *testing.T, rows string) Result {
	t.Helper()
	c, err := Parse([]byte(rowRuleContract))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	dir := filepath.Join(root, "findings", "demo")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f.md"), []byte("---\nrows:\n"+rows+"---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return c.Evaluate(Input{TreeRoot: root, Prefix: "findings/demo/", Start: time.Now().Add(-time.Minute), Answer: "x"})
}

func TestRowRules(t *testing.T) {
	const good = "  - {state: ok, verdict: pass, measured_at: \"2026-01-01T00:00:00Z\", last_ok: \"2026-01-01T00:00:00Z\", age_h: 2}\n" +
		"  - {state: never, verdict: fail, measured_at: null, last_ok: null, age_h: null}\n" +
		"  - {state: not_measured, verdict: unknown, measured_at: null, last_ok: null, age_h: null}\n"
	if r := rowEval(t, good); r.State != StateAccepted {
		t.Fatalf("good rows = %+v", r)
	}
	for name, tc := range map[string]struct{ rows, want string }{
		"ok without measured_at":   {"  - {state: ok, verdict: pass, measured_at: null, last_ok: x, age_h: 1}\n", "row 0 measured-when-ok-or-bad"},
		"bad without measured_at":  {good + "  - {state: bad, verdict: fail, measured_at: null, last_ok: null, age_h: null}\n", "row 3 measured-when-ok-or-bad"},
		"not measured but ok":      {"  - {state: not_measured, verdict: ok, measured_at: null, last_ok: null, age_h: null}\n", "row 0 not-measured-never-ok"},
		"age without last_ok":      {"  - {state: bad, verdict: fail, measured_at: t, last_ok: null, age_h: 4}\n", "row 0 age-with-last-ok"},
		"last_ok without age":      {"  - {state: bad, verdict: fail, measured_at: t, last_ok: t, age_h: null}\n", "row 0 age-with-last-ok"},
		"ok without last_ok":       {"  - {state: ok, verdict: pass, measured_at: t, last_ok: null, age_h: null}\n", "row 0 ok-has-last-ok"},
		"never with last_ok":       {"  - {state: never, verdict: fail, measured_at: t, last_ok: t, age_h: 1}\n", "row 0 never-has-no-last-ok"},
		"unprotected with last_ok": {"  - {state: unprotected, verdict: fail, measured_at: t, last_ok: t, age_h: 1}\n", "row 0 never-has-no-last-ok"},
	} {
		r := rowEval(t, tc.rows)
		if r.State != StateRejected || r.Checks[0].Code != "row-rule" || !strings.Contains(r.Checks[0].Detail, tc.want) {
			t.Errorf("%s: %+v", name, r.Checks)
		}
	}
	// the reason names rows and rule ids and quotes no row text
	c, _ := Parse([]byte(rowRuleContract))
	r := rowEval(t, "  - {state: ok, verdict: SECRET-ROW-TEXT, measured_at: null, last_ok: x, age_h: 1}\n")
	reason := c.FailureReason(r)
	if !strings.Contains(reason, "[row 0 measured-when-ok-or-bad]") || strings.Contains(reason, "SECRET") {
		t.Fatalf("reason = %q", reason)
	}
}

func TestRowRulesAreClosed(t *testing.T) {
	head := "agent_key: a\nmode: shadow\nchecks:\n  - id: r\n    kind: front_matter\n    list: rows\n    item_fields: [a]\n    row_rules:\n"
	for name, rule := range map[string]string{
		"no id":              "      - {iff_null: [a, b]}\n",
		"duplicate id":       "      - {id: x, iff_null: [a, b]}\n      - {id: x, iff_null: [a, c]}\n",
		"iff_null of one":    "      - {id: x, iff_null: [a]}\n",
		"iff_null same":      "      - {id: x, iff_null: [a, a]}\n",
		"iff_null with when": "      - {id: x, iff_null: [a, b], when: {field: a, in: [1]}}\n",
		"nothing":            "      - {id: x}\n",
		"two requires":       "      - {id: x, require: {field: a, not_null: true, null: true}}\n",
		"no require kind":    "      - {id: x, require: {field: a}}\n",
		"unknown key":        "      - {id: x, iff_null: [a, b], bogus: 1}\n",
		"when without in":    "      - {id: x, when: {field: a, in: []}, require: {field: b, not_null: true}}\n",
		"non-scalar not_in":  "      - {id: x, require: {field: b, not_in: [[1]]}}\n",
		"multi-line message": "      - {id: x, iff_null: [a, b], message: \"a\\nb\"}\n",
	} {
		if _, err := Parse([]byte(head + rule)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse([]byte("agent_key: a\nmode: shadow\nchecks:\n  - {id: r, kind: front_matter, of: finding, required: [a], row_rules: [{id: x, iff_null: [a, b]}]}\n")); err == nil {
		t.Error("row_rules on the finding's own fields accepted")
	}
}

// Two runs of one agent at the same time see each other's findings: what fails because of that is
// not this run's fault, and what fails anyway still rejects.
func TestSharedFindingsAreUncheckedNotRejected(t *testing.T) {
	other := strings.Replace(goodFinding, "status: findings", "status: odd", 1)
	for _, tc := range []struct {
		name, answer string
		files        map[string]string
		shared       bool
		want         string
		failed       string
	}{
		{"two findings, alone", "VERDICT: PAGE", map[string]string{"a.md": goodFinding, "b.md": goodFinding}, false, StateRejected, "finding-written finding-values"},
		{"two findings, shared", "VERDICT: PAGE", map[string]string{"a.md": goodFinding, "b.md": goodFinding}, true, StateUnchecked, ""},
		{"the answer still counts", "no verdict", map[string]string{"a.md": goodFinding, "b.md": goodFinding}, true, StateRejected, "verdict-line"},
		{"none written", "VERDICT: PAGE", nil, true, StateRejected, "finding-written finding-fields finding-values verdict-matches rows"},
		{"one and it is wrong", "VERDICT: PAGE", map[string]string{"a.md": other}, true, StateRejected, "finding-values"},
		{"one and it is right", "VERDICT: PAGE", map[string]string{"a.md": goodFinding}, true, StateAccepted, ""},
	} {
		r := mustParse(t).Evaluate(Input{TreeRoot: tree(t, tc.files), Prefix: "findings/demo/", Start: time.Now().Add(-time.Minute), Answer: tc.answer, Shared: tc.shared})
		if r.State != tc.want || strings.Join(r.Failed, " ") != tc.failed {
			t.Errorf("%s: %s %v (unchecked %v), want %s [%s]", tc.name, r.State, r.Failed, r.Unchecked, tc.want, tc.failed)
		}
	}
}
