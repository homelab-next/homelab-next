// SPDX-License-Identifier: Apache-2.0

package promptegress

// The private-address detector: the screener's address rules with only the private, loopback,
// link-local, shared and unique-local ranges kept.

import (
	"context"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

var privateNets = func() []netip.Prefix {
	v4 := func(a, b byte, bits int) netip.Prefix { return netip.PrefixFrom(netip.AddrFrom4([4]byte{a, b}), bits) }
	v6 := func(a, b, last byte, bits int) netip.Prefix {
		return netip.PrefixFrom(netip.AddrFrom16([16]byte{0: a, 1: b, 15: last}), bits)
	}
	return []netip.Prefix{v4(10, 0, 8), v4(172, 16, 12), v4(192, 168, 16), v4(100, 64, 10), v4(127, 0, 8),
		v4(169, 254, 16), v4(0, 0, 8), v6(0, 0, 1, 128), v6(0, 0, 0, 128), v6(0xfc, 0, 0, 7), v6(0xfe, 0x80, 0, 10)}
}()

func private(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range privateNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

var (
	ipv4Start = must(`\A\d{1,3}(?:\.\d{1,3}){3}`, ascii)
	ipv6Tail4 = must(`\A(?:[0-9A-Fa-f]{0,4}:){2,6}\d{1,3}(?:\.\d{1,3}){3}`, ascii)
	ipv6Full  = must(`\A(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}`, ascii)
	ipv6Short = must(`\A[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}`, ascii)
)

func digit(c byte) bool { return c >= '0' && c <= '9' }

// runs calls fn with the start and end of every maximal run of bytes in the set.
func runs(s string, in func(byte) bool, fn func(start, end int)) {
	for i := 0; i < len(s); {
		if !in(s[i]) {
			i++
			continue
		}
		j := i + 1
		for j < len(s) && in(s[j]) {
			j++
		}
		fn(i, j)
		i = j
	}
}

// versionBefore says whether the text ending at an address makes it a version or an OID.
func versionBefore(s string) bool {
	// the last 32 characters
	from := len(s)
	for n := 0; n < 32 && from > 0; n++ {
		_, size := utf8.DecodeLastRuneInString(s[:from])
		from -= size
	}
	w := []rune(s[from:])
	for i, r := range w {
		w[i] = foldRune(r)
	}
	word := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_' }
	endsWith := func(w []rune) bool {
		trail := 0 // non-word characters at the end
		for trail < len(w) && !word(w[len(w)-1-trail]) {
			trail++
		}
		body := w[:len(w)-trail]
		for _, k := range []struct {
			text string
			gap  int
		}{{"v", 0}, {"version", 3}, {"ver", 2}, {"oid", 3}} {
			n := len(k.text)
			if trail <= k.gap && len(body) >= n && string(body[len(body)-n:]) == k.text &&
				(len(body) == n || !word(body[len(body)-n-1])) {
				return true
			}
		}
		return false
	}
	// Python's $ also matches before a final newline
	return endsWith(w) || len(w) > 0 && w[len(w)-1] == '\n' && endsWith(w[:len(w)-1])
}

func addressPass(ctx context.Context, s string) []hit {
	var found []hit
	// private addresses only, before overlaps are resolved: a public one never cancels another
	add := func(start, end int, a netip.Addr) {
		if private(a) {
			found = append(found, hit{start, end, 0, s[start:end]})
		}
	}
	// IPv4: only at the start of a run of word characters and dots
	runs(s, func(c byte) bool { return wordByte(c) || c == '.' }, func(start, end int) {
		m := ipv4Start.FindString(s[start:end])
		if m == "" {
			return
		}
		e := start + len(m)
		if e < end && (wordByte(s[e]) || s[e] == '.' && e+1 < end && digit(s[e+1])) {
			return
		}
		for _, o := range strings.Split(m, ".") {
			if len(o) > 1 && o[0] == '0' {
				return
			}
		}
		a, err := netip.ParseAddr(m)
		if err != nil || versionBefore(s[:start]) {
			return
		}
		add(start, e, a)
	})
	if ctx.Err() != nil {
		return nil
	}
	// IPv6: only at the start of a run of word characters, colons and dots
	runs(s, func(c byte) bool { return wordByte(c) || c == '.' || c == ':' }, func(start, end int) {
		run := s[start:end]
		e := -1
		bad := func(n int, colonOnly bool) bool {
			if n >= len(run) {
				return false
			}
			c := run[n]
			if colonOnly {
				return wordByte(c) || c == ':' || c == '.' && n+1 < len(run) && digit(run[n+1])
			}
			return wordByte(c) || c == ':' || c == '.'
		}
		if m := ipv6Tail4.FindString(run); m != "" && !bad(len(m), false) {
			e = len(m)
		} else if m := ipv6Full.FindString(run); m != "" && !bad(len(m), true) {
			e = len(m)
		} else {
			hex := 0
			for hex < len(run) && (run[hex] == ':' || digit(run[hex]) || run[hex]|32 >= 'a' && run[hex]|32 <= 'f') {
				hex++
			}
			if strings.Contains(run[:hex], "::") {
				if m := ipv6Short.FindString(run); m != "" && !bad(len(m), true) {
					e = len(m)
				}
			}
		}
		if e < 0 {
			return
		}
		raw := run[:e]
		a, err := netip.ParseAddr(raw)
		if err != nil || !a.Is6() {
			return
		}
		groups, alpha := 0, true
		for _, g := range strings.Split(raw, ":") {
			if g == "" {
				continue
			}
			groups++
			if strings.ContainsAny(g, "0123456789.") {
				alpha = false
			}
		}
		if groups < 2 && !a.IsLoopback() || groups > 0 && alpha {
			return
		}
		add(start, start+e, a)
	})
	return resolve(found, nil)
}
