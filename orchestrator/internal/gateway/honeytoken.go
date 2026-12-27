// SPDX-License-Identifier: Apache-2.0

package gateway

// Honeytokens (ADR-0047 decision 10, docs/honeytokens.md): a call to a role that leaves the lab
// is scanned for the declared credential formats, names under the canary zone and the lab's own
// credentials. A candidate is digested and compared with the digests of the planted values; the
// gateway holds no value. A trip is answered as a TLP refusal of the same call.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed honeytoken_formats.json
var honeytokenFormatsJSON []byte

// HoneytokenConfig is gateway.json's honeytokens block: all three, or no block.
type HoneytokenConfig struct {
	DigestsFile  string `json:"digests_file"`
	DigestKeyEnv string `json:"digest_key_env"`
	CanaryZone   string `json:"canary_zone"`
}

// The reasons of a trip and the kinds of the lab's own credentials.
const (
	tripHoneytoken    = "honeytoken"
	tripLabCredential = "lab-credential"
	kindRunToken      = "run-token"
	kindGatewayKey    = "gateway-key"
)

// TripToken is what a trip found: a planted token's id and kind, or the kind of a lab credential.
type TripToken struct {
	ID   string `json:"id,omitempty"`
	Kind string `json:"kind"`
}

// TripFields are a usage record's fields of a trip, absent from every other record. They are the
// only place the gateway says why: the caller was answered as a TLP refusal or a bad key.
type TripFields struct {
	Trip   string      `json:"trip"`
	Tokens []TripToken `json:"trip_tokens"`
}

// ---------------------------------------------------------------- the scanner

// The candidate formats. The credential ones are read from honeytoken_formats.json (a
// byte-identical copy of homelabnext/honeytokens/formats.json); the others are here.
const (
	formatHostname   = "hostname"
	formatRunToken   = "run-token"
	formatGatewayKey = "gateway-key"
)

const (
	hnxRunStart     = "hnxrun1."
	maxRunClaims    = 4096
	runTagLen       = 43
	keyPrefix       = "sk-"
	minKeyCandidate = MinClientKeyBytes
	maxKeyCandidate = 512
	// seededKeyLen is the length of a key as `hnx secrets seed` draws it: sk- and 32 bytes
	seededKeyLen = len(keyPrefix) + 43
	// seededKeyLast are the characters 32 bytes in base64url can end with: the 43rd holds 4 bits
	seededKeyLast = "AEIMQUYcgkosw048"
	// keyCheckLabel is what the digest set's key_check is the HMAC of. A NUL begins it, which no
	// candidate holds
	keyCheckLabel = "\x00hnx honeytoken key check v1"
	maxLabel      = 63
	// maxUnescape is how many times over a string inside a string is read
	maxUnescape = 4
	// maxTripTokens is the most tokens one record names
	maxTripTokens = 8
)

type byteSet [256]bool

func setOf(chars string) (s byteSet) {
	for i := 0; i < len(chars); i++ {
		s[chars[i]] = true
	}
	return s
}

const alnum = "ABCDEFGHIJKLM" + "NOPQRSTUVWXYZ" + "abcdefghijklm" + "nopqrstuvwxyz" + "0123456789"

var (
	wordSet  = setOf(alnum + "_-") // a label, base64url
	alnumSet = setOf(alnum)
)

type credentialFormat struct {
	name     string
	prefix   []byte
	alphabet byteSet
	length   int
}

var credentialFormats = loadFormats(honeytokenFormatsJSON)

func loadFormats(data []byte) []credentialFormat {
	var doc struct {
		Credential map[string]struct {
			Prefix   string   `json:"prefix"`
			Alphabet []string `json:"alphabet"` // ranges: "AZ" is A to Z
			Length   int      `json:"length"`
		} `json:"credential"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || len(doc.Credential) == 0 {
		panic("honeytoken formats: unreadable")
	}
	var out []credentialFormat
	for _, name := range sortedKeys(doc.Credential) {
		f := doc.Credential[name]
		out = append(out, credentialFormat{name, []byte(f.Prefix), setOf(expandRanges(f.Alphabet)), f.Length})
	}
	return out
}

// expandRanges writes out ranges of two bytes each: "AZ" is A to Z.
func expandRanges(ranges []string) string {
	var out []byte
	for _, r := range ranges {
		if len(r) != 2 || r[0] > r[1] {
			panic("honeytoken formats: not a range")
		}
		for c := r[0]; c <= r[1]; c++ {
			out = append(out, c)
		}
	}
	return string(out)
}

// run counts the bytes of d from i that are in set, up to most.
func run(d []byte, i int, set *byteSet, most int) int {
	n := 0
	for i+n < len(d) && n < most && set[d[i+n]] {
		n++
	}
	return n
}

// scanCandidates reports every substring of d in a declared format, overlapping ones too. zone is
// the canary zone, lower case (empty: no hostnames). Each start is looked at once per format and a
// format's length is bounded, so the scan is linear in d.
func scanCandidates(d []byte, zone string, yield func(format string, c []byte)) {
	for i := 0; i < len(d); i++ {
		for k := range credentialFormats {
			f := &credentialFormats[k]
			if d[i] != f.prefix[0] || !bytes.HasPrefix(d[i:], f.prefix) {
				continue
			}
			if start := i + len(f.prefix); run(d, start, &f.alphabet, f.length) == f.length {
				yield(f.name, d[i:start+f.length])
			}
		}
		switch d[i] {
		case 'h':
			if !bytes.HasPrefix(d[i:], []byte(hnxRunStart)) {
				continue
			}
			claims := i + len(hnxRunStart)
			n := run(d, claims, &wordSet, maxRunClaims)
			dot := claims + n
			if n == 0 || dot >= len(d) || d[dot] != '.' || run(d, dot+1, &wordSet, runTagLen) != runTagLen {
				continue
			}
			yield(formatRunToken, d[i:dot+1+runTagLen])
		case 's':
			// a key starts at a word's start, and is the whole word
			if !bytes.HasPrefix(d[i:], []byte(keyPrefix)) || (i > 0 && wordSet[d[i-1]]) {
				continue
			}
			n := run(d, i, &wordSet, maxKeyCandidate+1)
			if n >= minKeyCandidate && n <= maxKeyCandidate {
				yield(formatGatewayKey, d[i:i+n])
			}
		case '.':
			if zone == "" || !foldHasPrefix(d[i+1:], zone) {
				continue
			}
			n := 0
			for n < maxLabel && n < i && wordSet[d[i-1-n]] {
				n++
			}
			if n > 0 {
				yield(formatHostname, d[i-n:i+1+len(zone)])
			}
		}
	}
}

func lowerByte(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// foldHasPrefix says whether d begins with prefix (lower case) in any ASCII case.
func foldHasPrefix(d []byte, prefix string) bool {
	if len(d) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if lowerByte(d[i]) != prefix[i] {
			return false
		}
	}
	return true
}

// unescape reads JSON string escapes anywhere in src into dst (which may be src: the result is
// never longer). A code point past ASCII becomes a byte no format holds.
func unescape(dst, src []byte) []byte {
	n := 0
	for i := 0; i < len(src); i++ {
		c := src[i]
		if c == '\\' && i+1 < len(src) {
			switch e := src[i+1]; e {
			case '"', '\\', '/':
				c = e
				i++
			case 'b', 'f', 'n', 'r', 't':
				c = ' '
				i++
			case 'u':
				if i+5 < len(src) {
					var b [2]byte
					if _, err := hex.Decode(b[:], src[i+2:i+6]); err == nil {
						if c = 0x80; b[0] == 0 && b[1] < 0x80 {
							c = b[1]
						}
						i += 5
					}
				}
			}
		}
		dst[n] = c
		n++
	}
	return dst[:n]
}

// ---------------------------------------------------------------- the detector

type plantedDigest struct {
	id, kind string
	sum      [sha256.Size]byte
}

// Honeytokens is the loaded detector. A nil one detects nothing.
type Honeytokens struct {
	zone string
	// digests by their first bytes, then compared whole in constant time
	digests map[uint64][]plantedDigest
	macs    sync.Pool
}

// maxDigestsBytes bounds the digest set file.
const maxDigestsBytes = 1 << 20

func head(sum []byte) (h uint64) {
	for _, b := range sum[:8] {
		h = h<<8 | uint64(b)
	}
	return h
}

// digester is one scan's HMAC and the room for its sums, so that a candidate allocates nothing.
type digester struct {
	mac hash.Hash
	sum [sha256.Size]byte
}

// match is the planted token value's digest belongs to.
func (h *Honeytokens) match(m *digester, value []byte) (TripToken, bool) {
	m.mac.Reset()
	m.mac.Write(value)
	sum := m.mac.Sum(m.sum[:0])
	for _, p := range h.digests[head(sum)] {
		if subtle.ConstantTimeCompare(sum, p.sum[:]) == 1 {
			return TripToken{ID: p.id, Kind: p.kind}, true
		}
	}
	return TripToken{}, false
}

type findings struct {
	tokens []TripToken
	lab    []TripToken
}

func addToken(list []TripToken, t TripToken) []TripToken {
	if len(list) >= maxTripTokens || slices.Contains(list, t) {
		return list
	}
	return append(list, t)
}

// trip is the outcome: planted tokens if any, else the lab's own credentials, else nil.
func (f *findings) trip() *TripFields {
	switch {
	case len(f.tokens) > 0:
		return &TripFields{Trip: tripHoneytoken, Tokens: f.tokens}
	case len(f.lab) > 0:
		return &TripFields{Trip: tripLabCredential, Tokens: f.lab}
	}
	return nil
}

// seededShape says whether c is what `hnx secrets seed` draws for a gateway key: sk- and 32
// random bytes in base64url. The length and the last character are certain. A capital, a small
// letter and a digit are asked too, which a URL's slug of that length seldom all has: a drawn key
// lacks a digit with probability 7e-4 (a capital or a small letter: under 1e-9). Such a key of
// this gateway is still found by the keys it holds. A slug with all of them and that ending is
// still taken for a key.
func seededShape(c []byte) bool {
	if len(c) != seededKeyLen || !strings.ContainsRune(seededKeyLast, rune(c[len(c)-1])) {
		return false
	}
	var upper, lower, digit bool
	for _, b := range c[len(keyPrefix):] {
		upper = upper || 'A' <= b && b <= 'Z'
		lower = lower || 'a' <= b && b <= 'z'
		digit = digit || '0' <= b && b <= '9'
	}
	return upper && lower && digit
}

// look judges every candidate of d. Every one is looked at, so a call with a token takes as long
// as one without.
func (h *Honeytokens) look(m *digester, d []byte, own func([]byte) bool, f *findings) {
	var lower [maxLabel + 256]byte
	scanCandidates(d, h.zone, func(format string, c []byte) {
		switch format {
		case formatRunToken:
			f.lab = addToken(f.lab, TripToken{Kind: kindRunToken})
			return
		case formatGatewayKey:
			// an api-key decoy is such a word too: the planted digests are asked by its own
			// format, so a decoy is reported as a honeytoken, which comes first
			if seededShape(c) || (own != nil && own(c)) {
				f.lab = addToken(f.lab, TripToken{Kind: kindGatewayKey})
			}
			return
		case formatHostname:
			if len(c) > len(lower) {
				return
			}
			for i, b := range c {
				lower[i] = lowerByte(b)
			}
			c = lower[:len(c)]
		}
		if t, ok := h.match(m, c); ok {
			f.tokens = addToken(f.tokens, t)
		}
	})
}

// scan reads the texts (a request body and the joined readings of its messages), and each again
// with its string escapes read, for a value written with escapes or inside a string's JSON.
func (h *Honeytokens) scan(own func([]byte) bool, texts ...[]byte) *TripFields {
	m := h.macs.Get().(*digester)
	defer h.macs.Put(m)
	var f findings
	var buf []byte
	for _, d := range texts {
		h.look(m, d, own, &f)
		for level := 0; level < maxUnescape && bytes.IndexByte(d, '\\') >= 0; level++ {
			if cap(buf) < len(d) {
				buf = make([]byte, len(d))
			}
			next := unescape(buf[:len(d)], d)
			if len(next) == len(d) {
				break
			}
			d = next
			h.look(m, d, own, &f)
		}
	}
	return f.trip()
}

// presented says whether a bearer token that opened nothing is a planted credential.
func (h *Honeytokens) presented(token string) *TripFields {
	if h == nil || token == "" {
		return nil
	}
	m := h.macs.Get().(*digester)
	defer h.macs.Put(m)
	if t, ok := h.match(m, []byte(token)); ok {
		return &TripFields{Trip: tripHoneytoken, Tokens: []TripToken{t}}
	}
	return nil
}

// ---------------------------------------------------------------- loading

func validZone(z string) bool {
	labels := strings.Split(z, ".")
	if len(z) > 190 || len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > maxLabel || l[0] == '-' || l[len(l)-1] == '-' ||
			strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return true
}

// validate holds the block to its rules; a missing member is refused by the config's strictness.
func (c *HoneytokenConfig) validate() (probs []string) {
	if c.DigestsFile == "" {
		probs = append(probs, "honeytokens.digests_file is empty")
	}
	if c.DigestKeyEnv == "" {
		probs = append(probs, "honeytokens.digest_key_env is empty")
	}
	if !validZone(c.CanaryZone) {
		probs = append(probs, "honeytokens.canary_zone is not a lower-case DNS name of two labels or more")
	}
	return probs
}

// LoadHoneytokens reads the digest set and its key: nil without a honeytokens block. A relative
// digests_file is read beside the config file (configDir). Its errors never hold the key or a
// digest.
func LoadHoneytokens(c *Config, configDir string, lookup func(string) (string, bool)) (*Honeytokens, error) {
	hc := c.Honeytokens
	if hc == nil {
		return nil, nil
	}
	refuse := func(format string, args ...any) (*Honeytokens, error) {
		return nil, &ConfigError{[]string{"honeytokens: " + fmt.Sprintf(format, args...)}}
	}
	key, ok := lookup(hc.DigestKeyEnv)
	if !ok || len(key) < MinClientKeyBytes {
		return refuse("environment variable %s is missing or shorter than %d bytes", hc.DigestKeyEnv, MinClientKeyBytes)
	}
	path := hc.DigestsFile
	if !filepath.IsAbs(path) {
		path = filepath.Join(configDir, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return refuse("the digest set cannot be read: %v", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxDigestsBytes+1))
	if err != nil || len(data) > maxDigestsBytes {
		return refuse("the digest set %s cannot be read whole", path)
	}
	set, check, err := parseDigests(data)
	if err != nil {
		return refuse("the digest set %s: %v", path, err)
	}
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(keyCheckLabel))
	if !hmac.Equal(m.Sum(nil), check) {
		return refuse("the digest set %s was made with another key: run hnx honeytokens digests", path)
	}
	h := &Honeytokens{zone: hc.CanaryZone, digests: set}
	secret := []byte(key)
	h.macs.New = func() any { return &digester{mac: hmac.New(sha256.New, secret)} }
	return h, nil
}

func parseDigests(data []byte) (map[uint64][]plantedDigest, []byte, error) {
	var doc struct {
		Version  int    `json:"version"`
		Verifier string `json:"verifier"`
		KeyCheck string `json:"key_check"`
		Digests  []struct {
			ID     string `json:"id"`
			Kind   string `json:"kind"`
			Digest string `json:"digest"`
		} `json:"digests"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, errors.New("not a digest set")
	}
	if doc.Version != 1 || doc.Verifier != "gateway" || doc.Digests == nil {
		return nil, nil, errors.New("not a version 1 digest set for the gateway")
	}
	check, err := hex.DecodeString(doc.KeyCheck)
	if err != nil || len(check) != sha256.Size {
		return nil, nil, errors.New("it has no key_check: run hnx honeytokens digests")
	}
	out := map[uint64][]plantedDigest{}
	for i, d := range doc.Digests {
		sum, err := hex.DecodeString(d.Digest)
		if err != nil || len(sum) != sha256.Size || d.ID == "" || (d.Kind != "credential" && d.Kind != "hostname") {
			return nil, nil, fmt.Errorf("entry %d is not an id, a kind of credential or hostname and a SHA-256 digest", i)
		}
		p := plantedDigest{id: d.ID, kind: d.Kind}
		copy(p.sum[:], sum)
		out[head(sum)] = append(out[head(sum)], p)
	}
	return out, check, nil
}

// ---------------------------------------------------------------- the server's part

// scanHoneytokens reads what the upstream of cl would get: the body as translated, before
// masking, and the message texts as a model reads them joined.
func (s *Server) scanHoneytokens(cl *call) *TripFields {
	texts := [][]byte{cl.data}
	for _, joined := range joinedReadings(cl.data) {
		texts = append(texts, []byte(joined))
	}
	return s.honey.scan(s.secrets.owns, texts...)
}

// refuseKey answers a bearer token that opened nothing, and records it when it is a planted one.
// The answer is the same either way.
func (s *Server) refuseKey(w http.ResponseWriter, r *http.Request) {
	errAuth.write(w)
	if s.honey == nil || s.usage == nil {
		return
	}
	_, bearer, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	for _, token := range []string{strings.TrimSpace(bearer), strings.TrimSpace(r.Header.Get("X-Api-Key"))} {
		if trip := s.honey.presented(token); trip != nil {
			code := errAuth.code
			s.usage.AppendRefusal(UsageRecord{TS: s.now().UTC().Format(time.RFC3339Nano), TurnID: newRequestID(),
				Key: unknownAlias, Owner: unknownAlias, CallType: "authenticate", Status: errAuth.status,
				ErrorCode: &code, Count: 1, TripFields: trip})
			return
		}
	}
}
