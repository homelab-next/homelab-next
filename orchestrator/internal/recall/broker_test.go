// SPDX-License-Identifier: Apache-2.0

package recall

import "testing"

// FuzzParse holds that no answer is read as "no recall" unless it says so with an empty list,
// and that every record taken names a recall.
func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"ok":true,"result":{"result":{"recalls":[]}}}`))
	f.Add([]byte(`{"ok":true,"result":{"result":{"recalls":[{"recall":"r.md","addressed":[]}]}}}`))
	f.Add([]byte(`{"ok":false,"error":"not-granted"}`))
	f.Add([]byte(`{`))
	f.Fuzz(func(t *testing.T, line []byte) {
		records, err := parse(line)
		if err != nil {
			return
		}
		if records == nil {
			t.Fatal("no list and no error")
		}
		for _, r := range records {
			if r.Recall == "" || (r.Problem == "" && r.Addressed == nil) {
				t.Fatalf("a record that names nothing: %+v", r)
			}
		}
	})
}
