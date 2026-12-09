// SPDX-License-Identifier: Apache-2.0

package grants

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// doc is a documentation address (RFC 5737's first block), built so no test names an endpoint.
func doc(n byte) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, n}) }

// doc6 is a documentation address of RFC 3849's prefix.
func doc6(n byte) netip.Addr {
	return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: n})
}

// networkCatalog is a catalog with one command kind and one network kind at url, declaring addrs.
func networkCatalog(url string, addrs ...string) string {
	return fmt.Sprintf(`kinds:
  notes:
    command: /usr/local/bin/notes-mcp
  search:
    url: %s
    timeout: 40
    addresses: [%s]
`, url, strings.Join(addrs, ", "))
}

const searchURL = "https://search.example.internal/mcp"

// A network kind renders as a server with its URL and its declared addresses, sorted, and nothing
// a command has; a grant may shorten or lengthen its timeout and set nothing else.
func TestRender_ANetworkKindCarriesItsURLAndDeclaredAddresses(t *testing.T) {
	c := parse(t, networkCatalog(searchURL, `"`+doc6(1).String()+`"`, doc(9).String(), doc(7).String()))
	out, err := c.Render([]Grant{{Name: "search", Kind: "search"}, {Name: "search-slow", Kind: "search", Timeout: 90}, {Name: "notes", Kind: "notes"}}, ownerA)
	if err != nil {
		t.Fatal(err)
	}
	s := out["search"]
	if s.URL != searchURL || s.Command != "" || s.Args != nil || s.Env != nil || s.Kind != "search" || s.Timeout != 40 {
		t.Fatalf("the network server: %+v", s)
	}
	if want := []netip.Addr{doc(7), doc(9), doc6(1)}; !slices.Equal(s.Addresses, want) {
		t.Fatalf("addresses %v, want %v", s.Addresses, want)
	}
	if out["search-slow"].Timeout != 90 {
		t.Fatalf("the grant's timeout: %+v", out["search-slow"])
	}
	if n := out["notes"]; n.URL != "" || n.Addresses != nil || n.Command == "" {
		t.Fatalf("a command's server: %+v", n)
	}
}

// What a network kind may not be: without an address, with anything that is not one plain
// address, with a URL the grants file could not hold, or with any part of a command's kind.
func TestLoadCatalog_ANetworkKindIsRefused(t *testing.T) {
	a := doc(7).String()
	many := make([]string, 0, MaxAddresses+1)
	for i := range MaxAddresses + 1 {
		many = append(many, doc(byte(i+1)).String())
	}
	extra := func(line string) string { return networkCatalog(searchURL, a) + "    " + line + "\n" }
	refused(t, map[string]string{
		"no address":                "kinds:\n  search:\n    url: " + searchURL + "\n",
		"an empty address list":     networkCatalog(searchURL),
		"a name":                    networkCatalog(searchURL, "search.example.internal"),
		"a prefix":                  networkCatalog(searchURL, doc(0).String()+"/24"),
		"a wildcard":                networkCatalog(searchURL, `"*"`),
		"any":                       networkCatalog(searchURL, "any"),
		"the unspecified address":   networkCatalog(searchURL, netip.IPv4Unspecified().String()),
		"the unspecified v6":        networkCatalog(searchURL, `"`+netip.IPv6Unspecified().String()+`"`),
		"a multicast address":       networkCatalog(searchURL, netip.AddrFrom4([4]byte{224, 0, 0, 1}).String()),
		"a zone":                    networkCatalog(searchURL, `"`+netip.IPv6LinkLocalAllNodes().WithZone("eth0").String()+`"`),
		"an address twice":          networkCatalog(searchURL, a, a),
		"an address and its v6":     networkCatalog(searchURL, a, `"::ffff:`+a+`"`),
		"too many":                  networkCatalog(searchURL, many...),
		"a URL with a query":        networkCatalog(searchURL+"?key=1", a),
		"a URL with credentials":    networkCatalog("https://user:pw@search.example.internal/mcp", a),
		"another scheme":            networkCatalog("ftp://search.example.internal/mcp", a),
		"an address not declared":   networkCatalog("http://"+doc(8).String()+":8080/mcp", a),
		"a command too":             extra("command: /usr/bin/search-mcp"),
		"args":                      extra("args: [--x]"),
		"an env":                    extra("env: {SEARCH_TIER: local}"),
		"a grant-settable key":      extra("allowed_env: [SEARCH_NAME]\n    free_env: {SEARCH_NAME: name}"),
		"a timeout out of range":    strings.Replace(networkCatalog(searchURL, a), "timeout: 40", "timeout: -1", 1),
		"addresses on a command":    "kinds:\n  notes:\n    command: /usr/local/bin/notes-mcp\n    addresses: [" + a + "]\n",
		"neither command nor url":   "kinds:\n  notes:\n    timeout: 5\n",
		"an unknown field (a typo)": "kinds:\n  search:\n    url: " + searchURL + "\n    adresses: [" + a + "]\n",
	})
	// a URL whose host is an address is fine when that address is declared
	parse(t, networkCatalog("http://"+a+":8080/mcp", a))
}

// Render gives a catalog built another way the same answers, and refuses a grant that sets an
// environment on a network server.
func TestRender_ANetworkKindFailsClosed(t *testing.T) {
	c := parse(t, networkCatalog(searchURL, doc(7).String()))
	if _, err := c.Render([]Grant{{Name: "search", Kind: "search", Env: map[string]string{"SEARCH_NAME": "x"}}}, ownerA); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a grant's env on a network server: %v", err)
	}
	for name, k := range map[string]Kind{
		"no address":    {URL: searchURL},
		"a name":        {URL: searchURL, Addresses: []string{"search.example.internal"}},
		"a prefix":      {URL: searchURL, Addresses: []string{doc(0).String() + "/24"}},
		"a command too": {URL: searchURL, Addresses: []string{doc(7).String()}, Command: "/usr/bin/x"},
	} {
		direct := &Catalog{zones: testZones, Kinds: map[string]Kind{"search": k}}
		if _, err := direct.Render([]Grant{{Name: "search", Kind: "search"}}, ownerA); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: rendered (%v)", name, err)
		}
	}
}
