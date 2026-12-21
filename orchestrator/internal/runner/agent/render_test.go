// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// gatewayAddr is testGatewayURL's address, as the render resolves it.
var gatewayAddr = netip.MustParseAddrPort(strings.TrimPrefix(testGatewayURL, "http://")).Addr()

func renderCfg() RenderConfig {
	return RenderConfig{
		ControllerUser: "orchestrator", Body: []string{"/usr/local/bin/runtime-body", "--profile", "100%$x"},
		GatewayURL: testGatewayURL, GatewayAddrs: []netip.Addr{gatewayAddr},
		InputRoot: DefaultInputRoot, OutputRoot: DefaultOutputRoot, ConfigRoot: DefaultConfigRoot,
		CredStore: DefaultCredStore, MemoryMax: "4G", TasksMax: 512, CPUQuota: "200%", RuntimeMax: 3 * time.Hour,
	}
}

func notes() runner.Server {
	return runner.Server{Kind: "notes", Command: "/usr/bin/notes-mcp", Args: []string{"--ro"}, Env: map[string]string{"NOTES_DIR": "/srv/notes"}}
}

func TestRender_EveryProfilesFilesAndTheRule(t *testing.T) {
	out, err := RenderUnits(renderCfg(), []UnitProfile{
		{Slug: "triage", Revision: "0123456789ab", Real: map[string]runner.Server{"notes": notes()}, Shadow: map[string]runner.Server{"notes": notes()}},
		{Slug: "hunt", Revision: "ba9876543210"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"etc/hnx-agent/triage/grants.json", "etc/hnx-agent/hunt/grants.json",
		"etc/systemd/system/hnx-agent-triage@.service", "etc/systemd/system/hnx-agent-hunt@.service",
		RenderPolkitRule,
	}
	if len(out) != len(want) {
		t.Fatalf("rendered %d files, want %d", len(out), len(want))
	}
	g := out["etc/hnx-agent/triage/grants.json"]
	if g.Mode != 0o640 || g.Group != "hnx-agent-triage" {
		t.Fatalf("grants file mode %o group %s", g.Mode, g.Group)
	}
	var doc map[string]any
	if err := json.Unmarshal(g.Data, &doc); err != nil {
		t.Fatal(err)
	}
	shape(t, "grants", loadSchema(t, "grants.schema.json"), doc)
	sum := sha256.Sum256(g.Data)
	tmpl := string(out["etc/systemd/system/hnx-agent-triage@.service"].Data)
	for _, line := range []string{
		"User=hnx-agent-triage", "Group=hnx-agent-triage",
		`ExecStart="/usr/local/bin/runtime-body" "--profile" "100%%$$x"`,
		`"HNX_GRANTS_SHA256=sha256:` + hex.EncodeToString(sum[:]) + `"`,
		"LoadCredentialEncrypted=gateway-key:/etc/credstore.encrypted/hnx-agent-triage.gateway-key",
		"LoadCredential=spec:/var/lib/orchestrator/runs/%i/in/spec",
		"TemporaryFileSystem=/var/lib/hnx-agent:ro /run/credentials:ro",
		"BindPaths=/var/lib/hnx-agent/triage/%i",
		"PrivatePIDs=yes", "ProtectProc=invisible", "ProtectHome=yes", "NoNewPrivileges=yes",
		"CapabilityBoundingSet=", "SystemCallFilter=~@privileged @resources @mount", "SystemCallErrorNumber=EPERM", "IPAddressDeny=any", "IPAddressAllow=" + gatewayAddr.String(),
		"MemoryMax=4G", "MemorySwapMax=0", "TasksMax=512", "CPUQuota=200%", "RuntimeMaxSec=10800",
		"KillMode=control-group", "Restart=no", "CollectMode=inactive-or-failed",
	} {
		if !strings.Contains(tmpl, line+"\n") {
			t.Errorf("the template lacks %q:\n%s", line, tmpl)
		}
	}
	rule := string(out[RenderPolkitRule].Data)
	for _, s := range []string{`subject.user != "orchestrator"`, `/^hnx-agent-(?:hunt|triage)@[0-9a-f]{32}\.service$/`, `indexOf("transient")`, `verb == "start" || verb == "stop"`} {
		if !strings.Contains(rule, s) {
			t.Errorf("the polkit rule lacks %q:\n%s", s, rule)
		}
	}
}

func TestRender_Refusals(t *testing.T) {
	bad := notes()
	bad.Env = map[string]string{"LD_PRELOAD": "/x.so"}
	other := notes()
	other.Args = []string{"--rw"}
	rel := notes()
	rel.Command = "notes-mcp"
	for name, c := range map[string]struct {
		mut      func(*RenderConfig)
		profiles []UnitProfile
	}{
		"no profile":         {nil, nil},
		"a long slug":        {nil, []UnitProfile{{Slug: "a-slug-much-too-long-for-a-user"}}},
		"a slug twice":       {nil, []UnitProfile{{Slug: "triage"}, {Slug: "triage"}}},
		"a denied env":       {nil, []UnitProfile{{Slug: "triage", Real: map[string]runner.Server{"notes": bad}}}},
		"lanes differ":       {nil, []UnitProfile{{Slug: "triage", Real: map[string]runner.Server{"notes": notes()}, Shadow: map[string]runner.Server{"notes": other}}}},
		"a relative command": {nil, []UnitProfile{{Slug: "triage", Real: map[string]runner.Server{"notes": rel}}}},
		"root controller":    {func(c *RenderConfig) { c.ControllerUser = "root" }, []UnitProfile{{Slug: "triage"}}},
		"no gateway address": {func(c *RenderConfig) { c.GatewayAddrs = nil }, []UnitProfile{{Slug: "triage"}}},
		"a relative body":    {func(c *RenderConfig) { c.Body = []string{"body"} }, []UnitProfile{{Slug: "triage"}}},
		"a bad memory max":   {func(c *RenderConfig) { c.MemoryMax = "4G\nUser=root" }, []UnitProfile{{Slug: "triage"}}},
		"a bad quota":        {func(c *RenderConfig) { c.CPUQuota = "lots" }, []UnitProfile{{Slug: "triage"}}},
		"no runtime":         {func(c *RenderConfig) { c.RuntimeMax = 0 }, []UnitProfile{{Slug: "triage"}}},
		"a relative root":    {func(c *RenderConfig) { c.OutputRoot = "var/lib" }, []UnitProfile{{Slug: "triage"}}},
	} {
		cfg := renderCfg()
		if c.mut != nil {
			c.mut(&cfg)
		}
		if _, err := RenderUnits(cfg, c.profiles); err == nil {
			t.Errorf("%s: rendered", name)
		}
	}
}

// The grants file's digest follows the profile and its servers, so a re-render after a change
// is a different file (and a different pin in the template).
func TestRender_TheDigestFollowsTheProfile(t *testing.T) {
	a, _, _ := renderGrants(UnitProfile{Slug: "triage", Revision: "0123456789ab", Real: map[string]runner.Server{"notes": notes()}})
	b, _, _ := renderGrants(UnitProfile{Slug: "triage", Revision: "0123456789ac", Real: map[string]runner.Server{"notes": notes()}})
	c, _, _ := renderGrants(UnitProfile{Slug: "triage", Revision: "0123456789ab"})
	if string(a) == string(b) || string(a) == string(c) {
		t.Fatal("the grants file does not follow the profile")
	}
}

// The status hub's token is a sealed credential of every unit when the deploy asks, and in no
// unit otherwise (a unit whose credential file is missing does not start).
func TestRender_TheActivityTokenIsASealedCredentialOnlyWhenAsked(t *testing.T) {
	line := "LoadCredentialEncrypted=activity-token:/etc/credstore.encrypted/hnx-agent-triage.activity-token\n"
	off, err := RenderUnits(renderCfg(), []UnitProfile{{Slug: "triage"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(off["etc/systemd/system/hnx-agent-triage@.service"].Data), "activity-token") {
		t.Fatal("the token is loaded without being asked for")
	}
	cfg := renderCfg()
	cfg.ActivityToken = true
	on, err := RenderUnits(cfg, []UnitProfile{{Slug: "triage"}})
	if err != nil {
		t.Fatal(err)
	}
	tmpl := string(on["etc/systemd/system/hnx-agent-triage@.service"].Data)
	if !strings.Contains(tmpl, line) {
		t.Fatalf("the unit lacks %q:\n%s", line, tmpl)
	}
	if strings.Count(tmpl, "activity-token") != 2 {
		t.Fatalf("the token is named outside its one line:\n%s", tmpl)
	}
}
