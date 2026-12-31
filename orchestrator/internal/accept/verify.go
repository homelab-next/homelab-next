// SPDX-License-Identifier: Apache-2.0

package accept

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Results of a check and of a whole contract.
const (
	StateAccepted  = "accepted"
	StateRejected  = "rejected"
	StateUnchecked = "unchecked"
)

// Verdict tokens parsed from the answer's last line.
const (
	VerdictPage            = "page"
	VerdictNoPage          = "no-page"
	VerdictCouldNotMeasure = "could-not-measure"
	VerdictNone            = "none"
)

var verdictLines = map[string]string{
	"VERDICT: PAGE":              VerdictPage,
	"VERDICT: NO PAGE":           VerdictNoPage,
	"VERDICT: COULD NOT MEASURE": VerdictCouldNotMeasure,
}

// findingMargin tolerates a filesystem's coarse modification times and a small clock skew, as the
// queue's findings check does.
const findingMargin = 5 * time.Second

const (
	maxFindingFiles = 64
	maxFindingBytes = 256 << 10
)

// Input is what a verification reads.
type Input struct {
	// TreeRoot and Prefix locate the run's findings directory (the profile's findings prefix for
	// the lane); either empty means findings cannot be measured, and every check that needs them
	// is unchecked.
	TreeRoot, Prefix string
	// Start is the run's dispatch time: a finding older than it (less the margin) is not this run's.
	Start time.Time
	// Shared says that another run of the agent in the same lane was going at some time of this
	// one. A finding does not name its run, so with several fresh ones a check that fails on them
	// cannot tell whose it is: it is unchecked.
	Shared bool
	// Answer is the run's final answer.
	Answer string
}

// CheckResult is the outcome of one check. Code is a short machine token for the log; it is never
// text taken from the run.
type CheckResult struct {
	ID      string
	Outcome string // pass, fail or unchecked
	Code    string
	// Detail names where a failed check failed: row indexes (from 0) and rule ids, never row text.
	Detail string
}

// Result is the outcome of a contract.
type Result struct {
	State     string
	Mode      string
	Verdict   string
	Checks    []CheckResult
	Failed    []string // ids of the failed checks, contract order
	Unchecked []string
}

// Record is the closed JSON the controller stores on the job and publishes from: names, codes and
// ids only.
type Record struct {
	State        string   `json:"state"`
	Mode         string   `json:"mode"`
	Verdict      string   `json:"verdict"`
	ChecksFailed []string `json:"checks_failed"`
}

// Record is the stored form of the result.
func (r Result) Record() Record {
	failed := r.Failed
	if failed == nil {
		failed = []string{}
	}
	return Record{State: r.State, Mode: r.Mode, Verdict: r.Verdict, ChecksFailed: failed}
}

// Encode is the record's JSON.
func (r Record) Encode() string {
	b, _ := json.Marshal(r)
	return string(b)
}

// DecodeRecord reads a stored record; ok is false for an empty or unreadable value.
func DecodeRecord(s string) (Record, bool) {
	var r Record
	if s == "" || json.Unmarshal([]byte(s), &r) != nil || r.State == "" {
		return Record{}, false
	}
	return r, true
}

// AllowsNoFinding reports whether the contract says a run may write no finding: one of its finding
// checks passes with none (a minimum or a count of 0, or a maximum alone). A nil contract says
// nothing, so it is false.
func (c *Contract) AllowsNoFinding() bool {
	if c == nil {
		return false
	}
	for _, ck := range c.Checks {
		if ck.Kind != KindFinding {
			continue
		}
		if o, _ := ck.evalFinding(findings{applicable: true}); o == "pass" {
			return true
		}
	}
	return false
}

// FailureReason is the fixed text of a reject: each failed check's id and authored message.
func (c *Contract) FailureReason(r Result) string {
	byID := map[string]*Check{}
	for _, ck := range c.Checks {
		byID[ck.ID] = ck
	}
	detail := map[string]string{}
	for _, c := range r.Checks {
		detail[c.ID] = c.Detail
	}
	var parts []string
	for _, id := range r.Failed {
		p := id + " (" + byID[id].Text() + ")"
		if d := detail[id]; d != "" {
			p += " [" + d + "]"
		}
		parts = append(parts, p)
	}
	return "rejected: " + strings.Join(parts, "; ")
}

// Verdict is the token of the answer's last non-empty line: page, no-page, could-not-measure, or
// none when that line is none of the three fixed verdict lines.
func Verdict(answer string) string {
	if v, ok := verdictLines[lastLine(answer)]; ok {
		return v
	}
	return VerdictNone
}

func lastLine(answer string) string {
	lines := strings.Split(strings.ReplaceAll(answer, "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimRight(lines[i], " \t\r"); l != "" {
			return l
		}
	}
	return ""
}

type finding struct {
	fm    map[string]any
	fmErr bool
}

// findings is the run's fresh finding files, read once for all checks.
type findings struct {
	applicable bool // false: they cannot be measured (no root or prefix, or an unreadable directory)
	files      []finding
}

func readFindings(in Input) findings {
	if in.TreeRoot == "" || in.Prefix == "" {
		return findings{}
	}
	root, err := os.OpenRoot(in.TreeRoot)
	if err != nil {
		return findings{}
	}
	defer root.Close()
	clean := strings.TrimSuffix(in.Prefix, "/")
	switch fi, err := root.Lstat(clean); {
	case errors.Is(err, fs.ErrNotExist):
		return findings{applicable: true}
	case err == nil && !fi.IsDir():
		return findings{applicable: true}
	}
	dir, err := root.Open(clean)
	if errors.Is(err, fs.ErrNotExist) {
		return findings{applicable: true}
	}
	if err != nil {
		return findings{}
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return findings{}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	cutoff, future := in.Start.Add(-findingMargin), time.Now().Add(findingMargin)
	out := findings{applicable: true}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().Before(cutoff) || info.ModTime().After(future) {
			continue
		}
		if len(out.files) >= maxFindingFiles {
			break
		}
		f, err := root.Open(clean + "/" + e.Name())
		if err != nil {
			return findings{}
		}
		data, err := io.ReadAll(io.LimitReader(f, maxFindingBytes))
		f.Close()
		if err != nil {
			return findings{}
		}
		fm, ok := frontMatter(data)
		out.files = append(out.files, finding{fm: fm, fmErr: !ok})
	}
	return out
}

// frontMatter is the YAML between the file's first line "---" and the next line "---".
func frontMatter(data []byte) (map[string]any, bool) {
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	if !strings.HasPrefix(s, "---\n") {
		return nil, false
	}
	rest := s[4:]
	end := strings.Index(rest, "\n---")
	if end < 0 {
		if !strings.HasPrefix(rest, "---") {
			return nil, false
		}
		end = -1
	}
	block := ""
	if end >= 0 {
		block = rest[:end]
	}
	var m map[string]any
	dec := yaml.NewDecoder(bytes.NewReader([]byte(block)))
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

func str(v any) string { return fmt.Sprint(v) }

// Evaluate runs every check of the contract over in. It never fails: a check that cannot be
// measured is unchecked.
func (c *Contract) Evaluate(in Input) Result {
	r := Result{Mode: c.Mode, Verdict: Verdict(in.Answer)}
	fnd := readFindings(in)
	last := lastLine(in.Answer)
	for _, ck := range c.Checks {
		out, code, detail := ck.evaluate(fnd, last)
		if out == "fail" && in.Shared && len(fnd.files) > 1 && ck.readsFindings() {
			out, code, detail = "unchecked", "shared-findings", ""
		}
		r.Checks = append(r.Checks, CheckResult{ID: ck.ID, Outcome: out, Code: code, Detail: detail})
		switch out {
		case "fail":
			r.Failed = append(r.Failed, ck.ID)
		case "unchecked":
			r.Unchecked = append(r.Unchecked, ck.ID)
		}
	}
	switch {
	case len(r.Failed) > 0:
		r.State = StateRejected
	case len(r.Unchecked) > 0:
		r.State = StateUnchecked
	default:
		r.State = StateAccepted
	}
	return r
}

// readsFindings reports whether the check's outcome depends on the run's finding files.
func (ck *Check) readsFindings() bool {
	return ck.Kind != KindAnswerLastLine && ck.Kind != KindAnswerField
}

func (ck *Check) evaluate(f findings, last string) (outcome, code, detail string) {
	switch ck.Kind {
	case KindAnswerLastLine:
		for _, l := range ck.lines() {
			if l == last {
				return "pass", "", ""
			}
		}
		return "fail", "answer-line", ""
	case KindAnswerField:
		o, c := ck.evalAnswerField(last)
		return o, c, ""
	case KindFinding:
		if !f.applicable {
			return "unchecked", "findings-unreadable", ""
		}
		o, c := ck.evalFinding(f)
		return o, c, ""
	case KindFrontMatter:
		if !f.applicable {
			return "unchecked", "findings-unreadable", ""
		}
		return ck.evalFrontMatter(f)
	default:
		if !f.applicable {
			return "unchecked", "findings-unreadable", ""
		}
		o, c := ck.evalConsistency(f, last)
		return o, c, ""
	}
}

// evalAnswerField reads one field of the JSON object on the answer's last line. An answer that is
// not such a record is a fail, not unchecked: the run did not say what it did.
func (ck *Check) evalAnswerField(last string) (string, string) {
	var rec map[string]any
	dec := json.NewDecoder(strings.NewReader(last))
	dec.UseNumber()
	if err := dec.Decode(&rec); err != nil || rec == nil {
		return "fail", "answer-record"
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "fail", "answer-record"
	}
	v, ok := rec[ck.Field]
	if !ok || v == nil {
		return "fail", "missing-field"
	}
	if ck.OneOf != nil {
		switch v.(type) {
		case string, bool, json.Number:
		default:
			return "fail", "value"
		}
		for _, want := range ck.OneOf {
			if want == str(v) {
				return "pass", ""
			}
		}
		return "fail", "value"
	}
	text, ok := v.(string)
	if !ok {
		return "fail", "value"
	}
	found := ck.lineRe == nil
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if matchesAny(ck.noLineRe, line) {
			return "fail", "excluded-line"
		}
		found = found || matchesAny(ck.lineRe, line)
	}
	if !found {
		return "fail", "no-matching-line"
	}
	return "pass", ""
}

func matchesAny(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func (ck *Check) evalFinding(f findings) (string, string) {
	lo, hi := 1, -1
	switch {
	case ck.Count != nil:
		lo, hi = *ck.Count, *ck.Count
	case ck.Min != nil || ck.Max != nil:
		lo = 0
		if ck.Min != nil {
			lo = *ck.Min
		}
		if ck.Max != nil {
			hi = *ck.Max
		}
	}
	n := len(f.files)
	if n < lo || (hi >= 0 && n > hi) {
		return "fail", "count"
	}
	for _, fi := range f.files {
		if len(ck.RequiredFrontMatter) > 0 || len(ck.Values) > 0 {
			if fi.fmErr {
				return "fail", "front-matter"
			}
		}
		for _, k := range ck.RequiredFrontMatter {
			if fi.fm[k] == nil {
				return "fail", "missing-field"
			}
		}
		for k, allowed := range ck.Values {
			v, ok := fi.fm[k]
			if !ok || !anyEqual(allowed, v) {
				return "fail", "value"
			}
		}
	}
	return "pass", ""
}

func anyEqual(allowed []any, v any) bool {
	for _, a := range allowed {
		if str(a) == str(v) {
			return true
		}
	}
	return false
}

func (ck *Check) evalFrontMatter(f findings) (string, string, string) {
	if len(f.files) == 0 {
		return "fail", "no-finding", ""
	}
	var broken []string
	for _, fi := range f.files {
		if fi.fmErr {
			return "fail", "front-matter", ""
		}
		if ck.List == "" {
			for _, k := range ck.Required {
				if fi.fm[k] == nil {
					return "fail", "missing-field", ""
				}
			}
			continue
		}
		rows, ok := fi.fm[ck.List].([]any)
		if !ok {
			return "fail", "missing-list", ""
		}
		if ck.MinItems != nil && len(rows) < *ck.MinItems {
			return "fail", "too-few-items", ""
		}
		for i, row := range rows {
			m, ok := row.(map[string]any)
			if !ok {
				return "fail", "bad-item", ""
			}
			for _, k := range ck.ItemFields {
				if _, has := m[k]; !has {
					return "fail", "missing-field", ""
				}
			}
			if ck.VerdictOneOf != nil {
				ok := false
				for _, v := range ck.VerdictOneOf {
					ok = ok || v == str(m["verdict"])
				}
				if !ok {
					return "fail", "value", ""
				}
			}
			for _, r := range ck.RowRules {
				if !r.holds(m) && len(broken) < maxDetail {
					broken = append(broken, fmt.Sprintf("row %d %s", i, r.ID))
				}
			}
		}
	}
	if len(broken) > 0 {
		return "fail", "row-rule", strings.Join(broken, ", ")
	}
	return "pass", "", ""
}

// maxDetail bounds how many broken rows a failure names.
const maxDetail = 5

func isNull(m map[string]any, k string) bool { v, ok := m[k]; return !ok || v == nil }

// holds reports whether the row meets the rule; a row the rule does not select meets it.
func (r *RowRule) holds(m map[string]any) bool {
	if r.IffNull != nil {
		return isNull(m, r.IffNull[0]) == isNull(m, r.IffNull[1])
	}
	if r.When != nil && (isNull(m, r.When.Field) || !anyEqual(r.When.In, m[r.When.Field])) {
		return true
	}
	q := r.Require
	switch {
	case q.NotNull:
		return !isNull(m, q.Field)
	case q.Null:
		return isNull(m, q.Field)
	default:
		return isNull(m, q.Field) || !anyEqual(q.NotIn, m[q.Field])
	}
}

func (ck *Check) evalConsistency(f findings, last string) (string, string) {
	for _, r := range ck.Rules {
		if r.When.AnswerLastLine != last {
			continue
		}
		if len(f.files) == 0 {
			return "fail", "no-finding"
		}
		for _, fi := range f.files {
			if fi.fmErr {
				return "fail", "front-matter"
			}
			for k, want := range r.Require {
				if v, ok := fi.fm[k]; !ok || str(v) != str(want) {
					return "fail", "mismatch"
				}
			}
		}
	}
	return "pass", ""
}
