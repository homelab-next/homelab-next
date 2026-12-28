// SPDX-License-Identifier: Apache-2.0

package runpack

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// What the helper's unit is given stays under what the service manager loads for one unit: of an
// answer the end only, from the start of a line, with the request saying so.
func TestRunReport_ALargeAnswerIsHandedInByItsEnd(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	block := "<<<report m>>>\n{}\n<<<end report m>>>\n"
	filled := func(line string, total int) string {
		s := strings.Repeat(line, (total-len(block))/len(line)) + block
		return strings.Repeat("x", total-len(s)) + s
	}
	for name, c := range map[string]struct {
		answer string
		cut    bool
		want   int // bytes handed over, -1 = from a line's start
	}{
		"small":              {block, false, len(block)},
		"the bound":          {filled("a\n", MaxAnswerTail), false, MaxAnswerTail},
		"as stored":          {filled(strings.Repeat("é", 333)+"\n", 1<<20), true, -1},
		"a line at the edge": {strings.Repeat("a", 99) + "\n" + strings.Repeat("b\n", MaxAnswerTail/2), true, MaxAnswerTail},
		"one long line":      {strings.Repeat("é", MaxAnswerTail), true, 0},
	} {
		t.Run(name, func(t *testing.T) {
			var got []byte
			var req ReportRequest
			var total int64
			r := &Reporter{RecordsDir: t.TempDir(), Dir: t.TempDir(), Limit: time.Minute}
			if err := os.MkdirAll(filepath.Join(r.RecordsDir, id), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(r.RecordsDir, id, resultFile), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(r.Copy(id), make([]byte, MaxReportFile), 0o600); err != nil {
				t.Fatal(err)
			}
			r.Launch = func(_ context.Context, _, dir string) (int, error) {
				got, _ = os.ReadFile(filepath.Join(dir, ReportAnswerFile))
				raw, _ := os.ReadFile(filepath.Join(dir, ReportRequestFile))
				_ = json.Unmarshal(raw, &req)
				entries, _ := os.ReadDir(dir)
				for _, e := range entries {
					info, _ := e.Info()
					total += info.Size()
				}
				return 1, nil
			}
			r.Report(context.Background(), ReportRequest{RunID: id, State: "done"}, c.answer)
			if total == 0 || total > credentialLimit-credentialRoom {
				t.Errorf("the files are %d bytes together", total)
			}
			if !strings.HasSuffix(c.answer, string(got)) || !utf8.Valid(got) {
				t.Errorf("not the answer's end")
			}
			switch start := len(c.answer) - len(got); {
			case c.want >= 0 && len(got) != c.want:
				t.Errorf("%d bytes, want %d", len(got), c.want)
			case c.want < 0 && (!strings.HasSuffix(string(got), block) || c.answer[start-1] != '\n' || len(got) > MaxAnswerTail):
				t.Errorf("%d bytes, not from a line's start", len(got))
			}
			want := 0
			if c.cut {
				want = len(c.answer)
			}
			if req.AnswerCut != c.cut || req.AnswerBytes != want {
				t.Errorf("answer_cut %v, answer_bytes %d", req.AnswerCut, req.AnswerBytes)
			}
		})
	}
}
