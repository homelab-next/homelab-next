// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The driver's render is the controller's: a request renders the template it names, and a bad
// one is a usage error. Its run needs systemd (CI's unit-launcher job); here only its refusals.
func TestRender(t *testing.T) {
	req := renderRequest{
		Slug: "triage", Body: []string{"/usr/bin/python3", "-I", "/opt/body.py"}, GatewayURL: "http://gw.example.internal",
		GatewayAddrs: []string{"::1"}, GrantsSHA256: "sha256:" + strings.Repeat("ab", 32), ControllerUser: "orchestrator",
		MemoryMax: "512M", TasksMax: 64, CPUQuota: "100%", RuntimeMaxS: 600,
	}
	file := filepath.Join(t.TempDir(), "req.json")
	b, _ := json.Marshal(req)
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := render([]string{file}); code != 0 {
		t.Fatalf("render = %d", code)
	}
	req.Slug = "Not A Slug"
	b, _ = json.Marshal(req)
	_ = os.WriteFile(file, b, 0o600)
	if code := render([]string{file}); code != 1 {
		t.Fatalf("a bad slug: render = %d", code)
	}
	if code := render(nil); code != 2 {
		t.Fatalf("no file: render = %d", code)
	}
}

func TestRun_Refusals(t *testing.T) {
	for name, in := range map[string]string{
		"not json":          "{",
		"an unknown class":  `{"exit_classes": {"1": "no-such-class"}}`,
		"an unknown mutant": `{"mutant": "no-such-mutant", "body": ["/bin/true"], "gateway_url": "x"}`,
		"no body":           `{"gateway_url": "x"}`,
	} {
		var out bytes.Buffer
		if code := run(strings.NewReader(in), &out); code != 2 {
			t.Errorf("%s: run = %d (%s)", name, code, out.String())
		}
	}
}
