// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	agentrunner "github.com/homelab-next/homelab-next/orchestrator/internal/runner/agent"
)

// unitSite is siteConfig with the agent runner's unit launcher; its gateway is an address, so the
// render resolves it without DNS. Its catalog is the example's with absolute commands, as both
// launchers require (a session's PATH is the unit's, not the catalog author's).
func unitSite(t *testing.T, edit func(string) string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(examples, "mcp/clients/orchestrator/mcp_catalog.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	catalog := filepath.Join(t.TempDir(), "mcp_catalog.yaml")
	writeFile(t, catalog, regexp.MustCompile(`(?m)^    command: (\w+)$`).ReplaceAllString(string(raw), "    command: /usr/bin/$1"), 0o644)
	cfg, _ := siteConfig(t, func(s string) string {
		s = replace("grants_catalog: "+examples+"/mcp/clients/orchestrator/mcp_catalog.yaml", "grants_catalog: "+catalog)(s)
		s = replace("runner:\n  kind: exec\n  exec: {argv: [/bin/true]}\n", "runner:\n  kind: agent\n  agent:\n    launcher: unit\n"+
			"    body: [/usr/local/bin/runtime-body]\n    gateway_url: 'http://"+loopback+":4000'\n")(s)
		s = replace("home: home-a", "home: main-reasoner")(s)
		if edit != nil {
			s = edit(s)
		}
		return s
	})
	return cfg
}

// withSystemd makes the host's service manager report version v (or err) for one test.
func withSystemd(t *testing.T, v int, err error) {
	t.Helper()
	old := systemdVersion
	systemdVersion = func() (int, error) { return v, err }
	t.Cleanup(func() { systemdVersion = old })
}

func TestAgentUnits_RendersEveryProfileAndChecksTheRender(t *testing.T) {
	cfg := unitSite(t, nil)
	out := t.TempDir()
	code, stdout, errs := runCmd(t, "agent-units", "--config", cfg, "--out", out)
	if code != exitOK {
		t.Fatalf("agent-units = %d\n%s%s", code, stdout, errs)
	}
	grants, err := os.ReadFile(filepath.Join(out, "etc/hnx-agent/collector/grants.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Profile string                    `json:"profile"`
		Servers map[string]map[string]any `json:"servers"`
	}
	if err := json.Unmarshal(grants, &doc); err != nil || doc.Profile != "collector" || len(doc.Servers) == 0 {
		t.Fatalf("grants file %s: %v", grants, err)
	}
	for _, p := range []string{"etc/systemd/system/hnx-agent-collector@.service", agentrunner.RenderPolkitRule} {
		if _, err := os.Stat(filepath.Join(out, p)); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ := os.Stat(filepath.Join(out, "etc/hnx-agent/collector/grants.json")); st.Mode().Perm() != 0o640 {
		t.Fatalf("grants file mode %o", st.Mode().Perm())
	}
	if code, stdout, errs := runCmd(t, "agent-units", "--config", cfg, "--out", out, "--check"); code != exitOK {
		t.Fatalf("--check after a render = %d\n%s%s", code, stdout, errs)
	}
	tmpl := filepath.Join(out, "etc/systemd/system/hnx-agent-collector@.service")
	writeFile(t, tmpl, "[Service]\nUser=root\n", 0o644)
	code, stdout, _ = runCmd(t, "agent-units", "--config", cfg, "--out", out, "--check")
	if code != exitProblem || !strings.Contains(stdout, "hnx-agent-collector@.service: differs") {
		t.Fatalf("--check on a changed template = %d\n%s", code, stdout)
	}
}

// noDNS resolves nothing but an address: the render's resolver, so no test asks the network.
type noDNS struct{}

func (noDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil, errors.New("no such host")
	}
	return []netip.Addr{ip}, nil
}

func init() { unitResolver = noDNS{} }

func TestAgentUnits_Refusals(t *testing.T) {
	for name, c := range map[string]struct {
		cfg  string
		want string
	}{
		"not the unit launcher": {agentSite(t, true, nil), "launcher unit"},
		"a gateway that does not resolve": {
			unitSite(t, replace("gateway_url: 'http://"+loopback+":4000'", "gateway_url: '"+unresolvedGateway+"'")), "does not resolve",
		},
	} {
		code, _, errs := runCmd(t, "agent-units", "--config", c.cfg, "--out", t.TempDir())
		if code != exitProblem || !strings.Contains(errs, c.want) {
			t.Errorf("%s: code %d, %s", name, code, errs)
		}
	}
	if code, _, _ := runCmd(t, "agent-units", "--config", unitSite(t, nil)); code != exitUsage {
		t.Errorf("no --out: code %d", code)
	}
}

// networkSite is unitSite with a network kind in its catalog (declaring addrs, a YAML list's
// items) that the collector profile is granted in both lanes; the profiles are a copy.
func networkSite(t *testing.T, addrs string) string {
	t.Helper()
	profiles := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(examples, "mcp/clients/orchestrator/profiles/collector.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, lane := range []string{"  real:\n", "  shadow:\n"} {
		if strings.Count(text, lane) != 1 {
			t.Fatalf("the example profile has no single %q", lane)
		}
		text = strings.Replace(text, lane, lane+"  - name: search\n    kind: search\n", 1)
	}
	writeFile(t, filepath.Join(profiles, "collector.yaml"), text, 0o644)
	return unitSite(t, func(s string) string {
		s = replace("profiles_dir: "+examples+"/mcp/clients/orchestrator/profiles", "profiles_dir: "+profiles)(s)
		at := regexp.MustCompile(`(?m)^grants_catalog: (.+)$`).FindStringSubmatch(s)
		if at == nil {
			t.Fatal("no grants_catalog line")
		}
		catalog, err := os.ReadFile(at[1])
		if err != nil {
			t.Fatal(err)
		}
		kind := "  search:\n    url: https://search.example.internal/mcp\n"
		if addrs != "" {
			kind += "    addresses: [" + addrs + "]\n"
		}
		writeFile(t, at[1], string(catalog)+kind, 0o644)
		return s
	})
}

// ADR-0051 decision 7, from the configuration to the files: a profile granted a network server
// gets that server's declared addresses in its template beside the gateway's, and its URL in its
// grants file; a network kind with no declared address, or with a name or a prefix for one, is
// refused before anything is written.
func TestAgentUnits_AGrantedNetworkServersDeclaredAddressesReachTheTemplate(t *testing.T) {
	first, second := netip.AddrFrom4([4]byte{192, 0, 2, 7}), netip.AddrFrom4([4]byte{192, 0, 2, 9})
	out := t.TempDir()
	code, stdout, errs := runCmd(t, "agent-units", "--config", networkSite(t, second.String()+", "+first.String()), "--out", out)
	if code != exitOK {
		t.Fatalf("agent-units = %d\n%s%s", code, stdout, errs)
	}
	tmpl, err := os.ReadFile(filepath.Join(out, "etc/systemd/system/hnx-agent-collector@.service"))
	if err != nil {
		t.Fatal(err)
	}
	want := "\nIPAddressDeny=any\nIPAddressAllow=" + loopback + " " + first.String() + " " + second.String() + "\n"
	if !strings.Contains(string(tmpl), want) || strings.Count(string(tmpl), "IPAddressAllow=") != 1 {
		t.Fatalf("the template lacks %q:\n%s", want, tmpl)
	}
	grants, err := os.ReadFile(filepath.Join(out, "etc/hnx-agent/collector/grants.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Servers map[string]map[string]any `json:"servers"`
	}
	if err := json.Unmarshal(grants, &doc); err != nil {
		t.Fatal(err)
	}
	if s := doc.Servers["search"]; s["transport"] != "http" || s["url"] != "https://search.example.internal/mcp" || len(s) != 4 {
		t.Fatalf("the network server in the grants file: %v", s)
	}
	for name, addrs := range map[string]string{
		"no declared address": "",
		"a name":              "search.example.internal",
		"a prefix":            first.String() + "/24",
		"a wildcard":          `"*"`,
	} {
		dir := t.TempDir()
		code, _, errs := runCmd(t, "agent-units", "--config", networkSite(t, addrs), "--out", dir)
		if code != exitProblem || !strings.Contains(errs, "search") {
			t.Errorf("%s: code %d, %s", name, code, errs)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%s: files were written: %v", name, left)
		}
	}
}

func TestCheck_TheUnitLauncherNeedsSystemd257(t *testing.T) {
	cfg := unitSite(t, nil)
	withSystemd(t, 259, nil)
	if code, out, errs := runCmd(t, "check", "--config", cfg); code != exitOK {
		t.Fatalf("systemd 259: check = %d\n%s%s", code, out, errs)
	}
	for v, err := range map[int]error{256: nil, 0: errors.New("no system bus")} {
		withSystemd(t, v, err)
		code, out, errs := runCmd(t, "check", "--config", cfg)
		if code != exitProblem || !strings.Contains(out+errs, "launcher unit") {
			t.Errorf("systemd %d (%v): check = %d\n%s%s", v, err, code, out, errs)
		}
	}
}

func TestCheck_TheUnitLauncherRefusesAGatewayKeyFile(t *testing.T) {
	cfg := unitSite(t, replace("    body: [/usr/local/bin/runtime-body]\n", "    body: [/usr/local/bin/runtime-body]\n    gateway_key_file: /etc/key\n"))
	withSystemd(t, 259, nil)
	if code, out, errs := runCmd(t, "check", "--config", cfg); code != exitProblem || !strings.Contains(out+errs, "gateway_key_file") {
		t.Fatalf("check = %d\n%s%s", code, out, errs)
	}
}

func TestSweepRuns_ReportsWhatItCouldNotClear(t *testing.T) {
	var logged bytes.Buffer
	logf := func(f string, a ...any) { logged.WriteString(f) }
	if err := sweepRuns(sweeper{}, logf); err != nil || logged.Len() != 0 {
		t.Fatalf("a clean sweep: %v, %q", err, logged.String())
	}
	if err := sweepRuns(sweeper{errors.New("stop: access denied")}, logf); err == nil || logged.Len() == 0 {
		t.Fatal("a failed sweep was not reported")
	}
}

type sweeper []error

func (s sweeper) Sweep(context.Context) []error { return s }
func (sweeper) Run(context.Context, runner.Session) (*runner.Result, error) {
	return nil, nil
}
