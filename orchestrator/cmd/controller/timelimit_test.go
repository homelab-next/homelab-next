// SPDX-License-Identifier: Apache-2.0

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCheck_AProfilesTimeLimit(t *testing.T) {
	for name, c := range map[string]struct {
		value string
		code  int
		out   string
		note  string
	}{
		"shorter": {"60", exitOK, "ok: 1 profiles", ""},
		"longer than the controller's": {"999999", exitOK, "ok: 1 profiles",
			"note: profile example-triage: max_runtime_s 999999 is longer than the controller's job limit"},
		"zero": {"0", exitProblem, "max_runtime_s must be a whole number of seconds from 1", ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "a.yaml"), "agent_key: example-triage\ntoolsets: {real: a, shadow: a}\nmax_runtime_s: "+c.value+"\n", 0o600)
			edits := []func(string) string{
				replace(examples+"/mcp/clients/orchestrator/profiles", dir),
				replace("grants_catalog: "+examples+"/mcp/clients/orchestrator/mcp_catalog.yaml\n", ""),
			}
			cfg, _ := siteConfig(t, func(s string) string {
				for _, e := range edits {
					s = e(s)
				}
				return s
			})
			code, out, errs := runCmd(t, "check", "--config", cfg)
			if code != c.code || !strings.Contains(out, c.out) {
				t.Fatalf("check = %d\n%s%s", code, out, errs)
			}
			if (c.note == "") == strings.Contains(errs, "max_runtime_s") || !strings.Contains(errs, c.note) {
				t.Fatalf("notes, want %q:\n%s", c.note, errs)
			}
		})
	}
}
