// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runpack"
)

// The usage stream's bounds (ADR-0051 decision 4).
const (
	DefaultMaxUsageBytes    = 1 << 20
	DefaultMaxResponseBytes = 1 << 20
	MaxLineBytes            = 16 << 10
	MaxDepth                = 8
)

var (
	spanRe    = regexp.MustCompile(`^[0-9a-f]{16}$`)
	toolRe    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	sessionRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	tsRe      = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`)
)

// record is one usage record, as read; its shape was checked by validRecord.
type record map[string]any

func (r record) typ() string { s, _ := r["type"].(string); return s }

// readBounded reads at most limit+1 bytes of path, opened O_NOFOLLOW|O_NONBLOCK so a link or a
// FIFO planted in its place is refused without blocking; nil when it is not a regular file (or
// missing). ADR-0051 decision 8.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, errors.New("not a regular file")
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, limit+1))
}

// maxReportBytes bounds the copy of a session's report file.
const maxReportBytes = runpack.MaxReportFile

// copyReport copies the report file the session left in out to dst, the controller's own 0600
// file, without reading it: no file is no copy. One that is a link, no plain file, unreadable or
// too large is copied as an empty file, which the helper records as unreadable. A copy that
// cannot be written is left out, and the helper then takes the report from the answer.
func copyReport(out, dst string) {
	if dst == "" {
		return
	}
	data, err := readBounded(filepath.Join(out, "report.json"), maxReportBytes)
	switch {
	case err == nil && data == nil:
		return
	case err != nil || len(data) > maxReportBytes:
		data = nil
	}
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr != nil || cerr != nil {
		_ = os.Remove(dst)
	}
}

// parseStream is the stream's records, or why it breaks a bound or holds an invalid record (the
// session is then Internal: a record that does not validate is never skipped).
func parseStream(raw []byte, limit int64) ([]record, string) {
	if int64(len(raw)) > limit {
		return nil, fmt.Sprintf("the usage stream is over %d bytes", limit)
	}
	var out []record
	for n, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if len(line) > MaxLineBytes {
			return nil, fmt.Sprintf("usage line %d is over %d bytes", n+1, MaxLineBytes)
		}
		var v any
		if err := json.Unmarshal(line, &v); err != nil {
			return nil, fmt.Sprintf("usage line %d is not JSON", n+1)
		}
		if depth(v) > MaxDepth {
			return nil, fmt.Sprintf("usage line %d nests past %d", n+1, MaxDepth)
		}
		rec, ok := v.(map[string]any)
		if !ok || !validRecord(rec) {
			return nil, fmt.Sprintf("usage line %d is not a usage record", n+1)
		}
		out = append(out, rec)
	}
	return out, ""
}

func depth(v any) int {
	d := 1
	switch x := v.(type) {
	case map[string]any:
		for _, e := range x {
			d = max(d, 1+depth(e))
		}
	case []any:
		for _, e := range x {
			d = max(d, 1+depth(e))
		}
	}
	return d
}

// countCalls counts the call records of a growing stream, each line within the stream's bounds;
// a line that is too long, too deep or not JSON (the last may still be being written) counts
// nothing. Progress liveness reads it.
func countCalls(raw []byte) int {
	n := 0
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(line) == 0 || len(line) > MaxLineBytes {
			continue
		}
		var v any
		if json.Unmarshal(line, &v) != nil || depth(v) > MaxDepth {
			continue
		}
		if m, ok := v.(map[string]any); ok && m["type"] == "call" {
			n++
		}
	}
	return n
}

// validRecord holds rec to schemas/runner/usage_record.schema.json 1.2: closed shapes per type,
// names and numbers only.
func validRecord(rec map[string]any) bool {
	allowed := func(keys ...string) bool {
		for k := range rec {
			if !slices.Contains(keys, k) {
				return false
			}
		}
		return true
	}
	count := func(k string, required bool) bool {
		v, ok := rec[k]
		if !ok {
			return !required
		}
		f, isNum := v.(float64)
		return isNum && f >= 0 && f == float64(int64(f))
	}
	str := func(k string, re *regexp.Regexp, required bool) bool {
		v, ok := rec[k]
		if !ok {
			return !required
		}
		s, isStr := v.(string)
		return isStr && re.MatchString(s) && (re != spanRe || s != zeros(16))
	}
	enum := func(k string, required bool, values ...string) bool {
		v, ok := rec[k]
		if !ok {
			return !required
		}
		s, isStr := v.(string)
		return isStr && slices.Contains(values, s)
	}
	switch rec["type"] {
	case "call":
		sized, ok := rec["sized"].(bool)
		if !ok || !str("role", slugRe, true) || !str("span_id", spanRe, true) {
			return false
		}
		if !sized {
			return allowed("type", "role", "sized", "span_id")
		}
		return allowed("type", "role", "sized", "input_tokens", "output_tokens", "cache_read_tokens", "span_id") &&
			count("input_tokens", true) && count("output_tokens", true) && count("cache_read_tokens", false)
	case "tool_call":
		return allowed("type", "server", "tool", "start", "duration_ms", "outcome", "span_id") &&
			str("server", slugRe, true) && str("tool", toolRe, true) && str("start", tsRe, true) &&
			count("duration_ms", true) && enum("outcome", true, "ok", "error", "refused") && str("span_id", spanRe, true)
	case "signal":
		return allowed("type", "signal") && enum("signal", true, "backend_absent")
	case "end":
		return allowed("type", "session_id", "turns", "budget_exhausted", "class", "report") &&
			enum("report", false, "written", "none") &&
			str("session_id", sessionRe, false) && count("turns", true) &&
			enum("budget_exhausted", false, "input_tokens", "output_tokens", "cost_usd", "tool_calls") &&
			enum("class", false, "ContextExceeded", "ToolCallParse", "TurnCap", "ConcurrencyLimited", "Stalled")
	}
	return false
}

// summary is the usage report the queue reads (runner.Result.Usage, and the session's usage
// file): the stream's counts and sizes, and of its records only the first runner.MaxToolEntries
// tool calls, names and numbers (the rest are counted). Unsized calls are counted, so a sum that
// misses them says so (unsized_calls). A call's prompt is its uncached plus its cached input:
// last_prompt_tokens is the last call's, max_prompt_tokens the largest one's, and each is left out
// when a call without a size could be the one.
func summary(recs []record, role string) map[string]any {
	var in, out, cache, calls, unsized, tools, last, largest float64
	cacheReported := false
	u := map[string]any{"model": role}
	var entries []any
	for _, r := range recs {
		switch r.typ() {
		case "call":
			calls++
			last = 0
			if r["sized"] == true {
				last = r["input_tokens"].(float64)
				in += last
				out += r["output_tokens"].(float64)
				if c, ok := r["cache_read_tokens"].(float64); ok {
					cache += c
					last += c
					cacheReported = true
				}
				largest = max(largest, last)
			} else {
				unsized++
			}
		case "tool_call":
			tools++
			if len(entries) < runner.MaxToolEntries {
				entries = append(entries, map[string]any{"span_id": r["span_id"], "server": r["server"], "tool": r["tool"],
					"start": r["start"], "duration_ms": r["duration_ms"], "outcome": r["outcome"]})
			}
		case "end":
			if id, ok := r["session_id"].(string); ok {
				u["session_id"] = id
			}
			u["turns"] = r["turns"]
			if b, ok := r["budget_exhausted"]; ok {
				u["budget_exhausted"] = b
			}
		}
	}
	u["api_calls"], u["unsized_calls"], u["tool_calls"] = calls, unsized, tools
	if len(entries) > 0 {
		u[runner.UsageToolEntries] = entries
		u[runner.UsageToolEntriesLeftOut] = tools - float64(len(entries))
	}
	if calls > unsized {
		u["input_tokens"], u["output_tokens"] = in, out
	}
	if last > 0 {
		u["last_prompt_tokens"] = last
	}
	if largest > 0 && unsized == 0 {
		u["max_prompt_tokens"] = largest
	}
	if cacheReported {
		u["cache_read_tokens"], u["cache_read_reported"] = cache, true
	}
	return u
}
