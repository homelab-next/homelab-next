// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// unresolvedGateway is a gateway URL on a reserved name, parsed and never dialled (the tests'
// resolver answers addresses only).
const unresolvedGateway = "http://gw.example.internal:4000"

// agentSite is siteConfig with the agent runner's development launcher; unisolated says whether
// it declares itself so.
func agentSite(t *testing.T, unisolated bool, edit func(string) string) string {
	t.Helper()
	keyDir := t.TempDir()
	writeFile(t, filepath.Join(keyDir, "gateway.key"), "key-fictional\n", 0o600)
	decl := ""
	if unisolated {
		decl = "    unisolated: true\n"
	}
	cfg, _ := siteConfig(t, func(s string) string {
		s = replace("runner:\n  kind: exec\n  exec: {argv: [/bin/true]}\n", "runner:\n  kind: agent\n  agent:\n    launcher: development\n"+decl+
			"    body: [/bin/true]\n    gateway_url: 'http://gw.example.internal:4000'\n    gateway_key_file: "+filepath.Join(keyDir, "gateway.key")+"\n")(s)
		s = replace("home: home-a", "home: main-reasoner")(s)
		if edit != nil {
			s = edit(s)
		}
		return s
	})
	return cfg
}

// ADR-0051 decision 9, the first bar: check refuses the development launcher unless the
// configuration declares it unisolated; with the declaration it passes.
func TestCheck_RefusesAnUndeclaredUnisolatedLauncher(t *testing.T) {
	code, out, errs := runCmd(t, "check", "--config", agentSite(t, false, nil))
	if code != exitProblem || !strings.Contains(out+errs, "unisolated: true") {
		t.Fatalf("check = %d\n%s%s", code, out, errs)
	}
	if code, out, errs := runCmd(t, "check", "--config", agentSite(t, true, nil)); code != exitOK {
		t.Fatalf("a declared development launcher: check = %d\n%s%s", code, out, errs)
	}
}

// The third bar, in the core: check --production refuses the development launcher outright.
func TestCheck_ProductionRefusesTheUnisolatedLauncher(t *testing.T) {
	code, out, errs := runCmd(t, "check", "--production", "--config", agentSite(t, true, nil))
	if code != exitProblem || !strings.Contains(out+errs, "production configuration never runs it") {
		t.Fatalf("check --production = %d\n%s%s", code, out, errs)
	}
	if code, out, errs := runCmd(t, "check", "--production", "--config", filepath.Join("..", "..", "deploy", "examples", "controller.yaml")); code != exitOK {
		t.Fatalf("the example under --production: %d\n%s%s", code, out, errs)
	}
}

// Under the agent kind a home is a model role, and a stall outlasts twice the gateway wait.
func TestCheck_TheAgentKindsSiteRules(t *testing.T) {
	for name, edit := range map[string]func(string) string{
		"home a path": replace("home: main-reasoner", "home: /srv/homes/a"),
		"short stall": replace("runner:\n", "runner:\n  stall_timeout_seconds: 3\n"),
	} {
		if code, out, errs := runCmd(t, "check", "--config", agentSite(t, true, edit)); code != exitProblem {
			t.Errorf("%s: check = %d\n%s%s", name, code, out, errs)
		}
	}
}

// The second bar: serve refuses the development launcher beyond loopback, and on a host with the
// unit launcher's units or users.
func TestServe_RefusesTheUnisolatedLauncherBeyondLoopbackOrBesideAgentUnits(t *testing.T) {
	for _, addr := range []string{":8088", "0.0.0.0:8088", "[::]:8088", "192.0.2.10:8088"} {
		cfg := agentSite(t, true, replace("http_addr: "+loopbackBind, "http_addr: '"+addr+"'"))
		var b bytes.Buffer
		if code := serve([]string{"--config", cfg}, &b, &serveHooks{hostRoot: t.TempDir()}); code != exitProblem || !strings.Contains(b.String(), "beyond loopback") {
			t.Errorf("%s: serve = %d: %s", addr, code, b.String())
		}
	}
	for name, file := range map[string][2]string{
		"unit":  {"etc/systemd/system/hnx-agent-triage.service", "[Service]\n"},
		"user":  {"etc/passwd", "root:x:0:0::/root:/bin/sh\nhnx-agent-triage:x:990:990::/nonexistent:/usr/sbin/nologin\n"},
		"group": {"etc/group", "hnx-agent-triage:x:990:\n"},
	} {
		root := t.TempDir()
		p := filepath.Join(root, file[0])
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, p, file[1], 0o644)
		var b bytes.Buffer
		if code := serve([]string{"--config", agentSite(t, true, nil)}, &b, &serveHooks{hostRoot: root}); code != exitProblem || !strings.Contains(b.String(), "isolated sessions") {
			t.Errorf("%s: serve = %d: %s", name, code, b.String())
		}
	}
}

func TestLoopbackOnly(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:1": true, "[::1]:1": true, "localhost:1": true, ":1": false, "0.0.0.0:1": false, "example.internal:1": false, "nonsense": false} {
		if got := loopbackOnly(addr); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}
