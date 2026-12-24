// SPDX-License-Identifier: Apache-2.0

package accept

import (
	"strings"
	"testing"
)

const fieldContract = `agent_key: demo-job
mode: shadow
checks:
  - {id: finished, kind: answer_field, field: outcome, one_of: [done]}
  - {id: status, kind: answer_field, field: code, one_of: ["0"]}
  - id: wrote
    kind: answer_field
    field: log_tail
    line_matches: ['^wrote [1-9][0-9]* rows$', '^nothing to do$']
    no_line_matches: ['stage skipped']
`

func TestAnswerField(t *testing.T) {
	c, err := Parse([]byte(fieldContract))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		answer, failed string
	}{
		"good":             {`{"outcome":"done","code":0,"log_tail":"start\nwrote 12 rows\r\n"}`, ""},
		"says why":         {`{"outcome":"done","code":"0","log_tail":"nothing to do"}`, ""},
		"text before":      {"started\n" + `{"outcome":"done","code":0,"log_tail":"wrote 1 rows"}`, ""},
		"zero":             {`{"outcome":"done","code":0,"log_tail":"wrote 0 rows"}`, "wrote"},
		"half":             {`{"outcome":"done","code":0,"log_tail":"a stage skipped\nwrote 3 rows"}`, "wrote"},
		"skipped":          {`{"outcome":"skipped"}`, "finished,status,wrote"},
		"other status":     {`{"outcome":"done","code":1,"log_tail":"wrote 3 rows"}`, "status"},
		"field not scalar": {`{"outcome":["done"],"code":0,"log_tail":7}`, "finished,wrote"},
		"null field":       {`{"outcome":null,"code":0,"log_tail":"wrote 3 rows"}`, "finished"},
		"empty":            {"", "finished,status,wrote"},
		"prose":            {"all went well", "finished,status,wrote"},
		"an array":         {`["done"]`, "finished,status,wrote"},
		"cut":              {`{"outcome":"done","code":0,"log_tail":"wrote 3 ro`, "finished,status,wrote"},
		"two objects":      {`{"outcome":"done","code":0,"log_tail":"wrote 3 rows"} {}`, "finished,status,wrote"},
	} {
		r := c.Evaluate(Input{Answer: tc.answer})
		if got := strings.Join(r.Failed, ","); got != tc.failed {
			t.Errorf("%s: failed %q, want %q", name, got, tc.failed)
		}
		want := StateAccepted
		if tc.failed != "" {
			want = StateRejected
		}
		if r.State != want {
			t.Errorf("%s: state %s, want %s", name, r.State, want)
		}
	}
	if c.AllowsNoFinding() {
		t.Error("an answer_field contract says nothing about findings")
	}
}

func TestAnswerFieldRefused(t *testing.T) {
	for name, check := range map[string]string{
		"no field":        `{id: a, kind: answer_field, one_of: [done]}`,
		"bad field":       `{id: a, kind: answer_field, field: "Log Tail", one_of: [done]}`,
		"no condition":    `{id: a, kind: answer_field, field: outcome}`,
		"both conditions": `{id: a, kind: answer_field, field: outcome, one_of: [done], line_matches: [x]}`,
		"empty one_of":    `{id: a, kind: answer_field, field: outcome, one_of: []}`,
		"empty matches":   `{id: a, kind: answer_field, field: outcome, line_matches: []}`,
		"empty excludes":  `{id: a, kind: answer_field, field: outcome, no_line_matches: []}`,
		"empty pattern":   `{id: a, kind: answer_field, field: outcome, line_matches: [""]}`,
		"bad pattern":     `{id: a, kind: answer_field, field: outcome, line_matches: ["("]}`,
		"bad exclude":     `{id: a, kind: answer_field, field: outcome, no_line_matches: ["("]}`,
		"foreign key":     `{id: a, kind: answer_field, field: outcome, one_of: [done], count: 1}`,
		"key elsewhere":   `{id: a, kind: finding, field: outcome}`,
		"matches in last": `{id: a, kind: answer_last_line, in: [x], line_matches: [x]}`,
	} {
		if _, err := Parse([]byte("agent_key: demo-job\nmode: shadow\nchecks:\n  - " + check + "\n")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
