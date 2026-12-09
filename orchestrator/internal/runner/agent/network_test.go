// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// addr is a documentation address (RFC 5737's first block), built so no test names an endpoint.
func addr(n byte) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, n}) }

const searchURL = "https://search.example.internal/mcp"

func search(addrs ...netip.Addr) runner.Server {
	return runner.Server{Kind: "search", URL: searchURL, Addresses: addrs}
}

// allowLine is the template's one IPAddressAllow= line.
func allowLine(t *testing.T, tmpl []byte) string {
	t.Helper()
	var found []string
	for _, line := range strings.Split(string(tmpl), "\n") {
		if strings.HasPrefix(line, "IPAddressAllow=") {
			found = append(found, strings.TrimPrefix(line, "IPAddressAllow="))
		}
	}
	if len(found) != 1 || !strings.Contains(string(tmpl), "\nIPAddressDeny=any\n") {
		t.Fatalf("want IPAddressDeny=any and one IPAddressAllow= line, got %q", found)
	}
	return found[0]
}

// ADR-0051 decision 7: a profile's unit allows the gateway, the named resolvers and the declared
// addresses of the network servers that profile is granted, each one plain address; the grants
// file gives the body the server's URL and nothing a command has; and a profile granted no
// network server allows the gateway alone, whatever its neighbours are granted.
func TestRender_AGrantedNetworkServersAddressesAreAllowedAndNoOthers(t *testing.T) {
	resolver := addr(53)
	cfg := renderCfg()
	cfg.ResolverAddrs = []netip.Addr{resolver}
	six := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})
	out, err := RenderUnits(cfg, []UnitProfile{
		{Slug: "triage", Revision: "0123456789ab",
			Real:   map[string]runner.Server{"notes": notes(), "search": search(addr(9), addr(7))},
			Shadow: map[string]runner.Server{"search": search(addr(9), addr(7)), "lookup": {URL: "http://" + addr(7).String() + ":8080", Addresses: []netip.Addr{addr(7), six}}}},
		{Slug: "hunt", Revision: "ba9876543210", Real: map[string]runner.Server{"notes": notes()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{gatewayAddr.String(), addr(7).String(), addr(9).String(), resolver.String(), six.String()}, " ")
	got := strings.Fields(allowLine(t, out["etc/systemd/system/hnx-agent-triage@.service"].Data))
	if len(got) != 5 {
		t.Fatalf("IPAddressAllow=%v, want the five of %s", got, want)
	}
	for _, a := range got {
		if ip, err := netip.ParseAddr(a); err != nil || !strings.Contains(" "+want+" ", " "+ip.String()+" ") {
			t.Errorf("IPAddressAllow= holds %q, which is not one of %s", a, want)
		}
	}
	if got := allowLine(t, out["etc/systemd/system/hnx-agent-hunt@.service"].Data); got != gatewayAddr.String()+" "+resolver.String() && got != resolver.String()+" "+gatewayAddr.String() {
		t.Errorf("a profile with no network server allows %q", got)
	}
	g := out["etc/hnx-agent/triage/grants.json"].Data
	var doc map[string]any
	if err := json.Unmarshal(g, &doc); err != nil {
		t.Fatal(err)
	}
	shape(t, "grants", loadSchema(t, "grants.schema.json"), doc)
	var file grantsFile
	if err := json.Unmarshal(g, &file); err != nil {
		t.Fatal(err)
	}
	if s := file.Servers["search"]; s.Transport != "http" || s.URL != searchURL || s.Kind != "search" || s.Locality != "non-local" ||
		s.Command != "" || s.Args != nil || s.Env != nil {
		t.Errorf("the network server in the grants file: %+v", s)
	}
	if s := file.Servers["lookup"]; s.Kind != "lookup" || s.Transport != "http" {
		t.Errorf("a network server with no kind takes its id: %+v", s)
	}
	if strings.Contains(string(g), addr(9).String()) || strings.Contains(string(g), "addresses") {
		t.Errorf("the grants file holds the addresses, which are the unit's:\n%s", g)
	}
}

// A network server is refused when nothing was declared for it to be reached at, or when what
// was declared would widen the unit past plain addresses.
func TestRender_ANetworkServerWithoutAPlainDeclaredAddressIsRefused(t *testing.T) {
	zone := netip.IPv6LinkLocalAllNodes().WithZone("eth0")
	withCommand := search(addr(7))
	withCommand.Command = "/usr/bin/search-mcp"
	withEnv := search(addr(7))
	withEnv.Env = map[string]string{"SEARCH_TIER": "local"}
	query := search(addr(7))
	query.URL = searchURL + "?key=1"
	other := search(addr(7))
	other.URL = "https://other.example.internal/mcp"
	for name, lanes := range map[string][2]map[string]runner.Server{
		"no declared address":     {{"search": search()}},
		"the zero address":        {{"search": search(netip.Addr{})}},
		"the unspecified address": {{"search": search(netip.IPv4Unspecified())}},
		"the unspecified v6":      {{"search": search(netip.IPv6Unspecified())}},
		"a multicast address":     {{"search": search(netip.AddrFrom4([4]byte{224, 0, 0, 1}))}},
		"a zone":                  {{"search": search(zone)}},
		"a command too":           {{"search": withCommand}},
		"an env":                  {{"search": withEnv}},
		"a URL with a query":      {{"search": query}},
		"lanes differ":            {{"search": search(addr(7))}, {"search": other}},
	} {
		if _, err := RenderUnits(renderCfg(), []UnitProfile{{Slug: "triage", Real: lanes[0], Shadow: lanes[1]}}); err == nil {
			t.Errorf("%s: rendered", name)
		}
	}
	for name, addr := range map[string]netip.Addr{"the unspecified address": netip.IPv4Unspecified(), "a zone": zone, "the zero address": {}} {
		if _, err := RenderTemplate(renderCfg(), "triage", "sha256:"+strings.Repeat("0", 64), []netip.Addr{addr}); err == nil {
			t.Errorf("a template with %s as a server's address rendered", name)
		}
	}
}

// The development launcher gives the body the same grants entry (it confines nothing, so the
// addresses are checked and not enforced), and refuses the same servers.
func TestGrants_TheDevelopmentLauncherHoldsANetworkServerToTheSameRules(t *testing.T) {
	data, pin, err := buildGrants(runner.Session{AgentKey: "triage", Servers: map[string]runner.Server{"search": search(addr(7)), "notes": notes()}})
	if err != nil || !strings.HasPrefix(pin, "sha256:") {
		t.Fatal(err, pin)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	shape(t, "grants", loadSchema(t, "grants.schema.json"), doc)
	var file grantsFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if s := file.Servers["search"]; s.Transport != "http" || s.URL != searchURL || s.Command != "" {
		t.Fatalf("the network server: %+v", s)
	}
	if _, _, err := buildGrants(runner.Session{AgentKey: "triage", Servers: map[string]runner.Server{"search": search()}}); err == nil {
		t.Fatal("a network server with no declared address was given to a body")
	}
}

// Decision 3's staleness check reads a network server's URL: a catalog whose URL changed since
// the deploy rendered the grants file refuses the run until a re-render.
func TestUnit_ADeployedNetworkServerMustBeTheOneGranted(t *testing.T) {
	dir := t.TempDir()
	p := UnitProfile{Slug: "triage", Revision: "0123456789ab", Real: map[string]runner.Server{"search": search(addr(7))}}
	data, _, err := renderGrants(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "triage"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "triage", "grants.json"), data, 0o640); err != nil {
		t.Fatal(err)
	}
	r := &Runner{}
	r.cfg.Unit.ConfigRoot = dir
	if err := r.checkDeployed("triage", p.Real); err != nil {
		t.Fatalf("the server as deployed: %v", err)
	}
	moved := search(addr(7))
	moved.URL = "https://elsewhere.example.internal/mcp"
	if err := r.checkDeployed("triage", map[string]runner.Server{"search": moved}); err == nil {
		t.Fatal("a server whose URL changed since the deploy was started")
	}
	if err := r.checkDeployed("triage", map[string]runner.Server{"search": {Kind: "search", Command: "/usr/bin/search-mcp"}}); err == nil {
		t.Fatal("a command in place of the deployed network server was started")
	}
}
