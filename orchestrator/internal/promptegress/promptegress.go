// SPDX-License-Identifier: Apache-2.0

// Package promptegress is the gateway's copy of the prompt check (ADR-0061 decisions 4 to 9): the
// text of a prompt is looked at before it leaves the lab. The reference is homelabnext.prompt_egress;
// both pass conformance/fixtures/prompt_egress_vectors.json. It fails closed, and neither a
// verdict nor anything else here holds the prompt, a matched value or a deny-list term: class names,
// counts, a digest and a size. Standard library only (the gateway's rule, ADR-0026).
package promptegress

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// RuleVersion is the reference's: bumped when a class or a detector changes meaning.
const RuleVersion = "1"

// The verdicts.
const (
	Allowed  = "allowed"
	Refused  = "refused"
	Observed = "observed"
)

// The classes that are not the screener's own names.
const (
	PrivateAddress = "private-address"
	RawLog         = "raw-log"
	Unscannable    = "unscannable"
	CallShape      = "call-shape"
	Error          = "error"
)

// Classes is every class, in the reference's order.
var Classes = []string{"private-key", "jwt", "token", "secret", "denylist", PrivateAddress, RawLog,
	Unscannable, CallShape, Error}

// Verdict is the outcome of one check. It holds no prompt text and no matched value.
type Verdict struct {
	Verdict string
	Classes map[string]int // class -> count
	SHA256  string
	Size    int
	// Checked is false when the check could not read or finish the prompt.
	Checked bool
	// Releasable is false when an operator cannot release it: the check did not see the call
	// whole, or failed itself.
	Releasable bool
}

// ClassNames is the classes found, sorted.
func (v Verdict) ClassNames() []string {
	out := make([]string, 0, len(v.Classes))
	for c := range v.Classes {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// Summary is the classes with their counts, for a log line: "secret=1,token=2".
func (v Verdict) Summary() string {
	var out []string
	for _, c := range v.ClassNames() {
		out = append(out, c+"="+strconv.Itoa(v.Classes[c]))
	}
	return strings.Join(out, ",")
}

// Prompt is what one call sends out.
type Prompt struct {
	// Document is the whole call as one text: the digest, the size bound and what is held are of
	// these bytes.
	Document []byte
	// Text is the prose of the call, one value after another: every content rule reads it.
	Text string
	// Fields is the same call as "name: value" lines (and JSON that a value holds, decoded): every
	// rule but the raw-log count reads it, which the names would dilute.
	Fields string
	// Also is other readings of the same call, judged by every rule: text parts joined as a
	// translation joins them, and the strings decoded out of JSON that a value holds.
	Also []string
	// Unread is a class the caller already knows: Unscannable for content that is not text,
	// CallShape for a body the caller could not read whole. "" is none.
	Unread string
}

func (s *Settings) verdict(v Verdict) Verdict {
	switch {
	case len(v.Classes) == 0:
		v.Verdict = Allowed
	case s.Mode == ModeObserve:
		v.Verdict = Observed
	default:
		v.Verdict = Refused
	}
	return v
}

// Check checks one whole prompt given as text.
func Check(ctx context.Context, prompt []byte, s *Settings) Verdict {
	return s.CheckPrompt(ctx, Prompt{Document: prompt, Text: string(prompt)})
}

// CheckPrompt checks one call. It never panics: a fault, or a context that ends, refuses (in
// observe mode it is "observed" with Checked false).
func (s *Settings) CheckPrompt(ctx context.Context, p Prompt) (v Verdict) {
	sum := sha256.Sum256(p.Document)
	base := Verdict{SHA256: hex.EncodeToString(sum[:]), Size: len(p.Document), Classes: map[string]int{}}
	unchecked := func(class string, releasable bool) Verdict {
		out := base
		out.Classes = map[string]int{class: 1}
		out.Releasable = releasable
		return s.verdict(out)
	}
	defer func() {
		if recover() != nil { // the cause is not echoed: it could carry the prompt
			v = unchecked(Error, false)
		}
	}()
	switch {
	case p.Unread == CallShape:
		return unchecked(CallShape, false)
	case len(p.Document) > s.MaxBytes:
		return unchecked(Unscannable, true)
	case !utf8.Valid(p.Document) || !utf8.ValidString(p.Text) || !utf8.ValidString(p.Fields):
		return unchecked(Unscannable, true)
	}
	counts := map[string]int{}
	// the readings are of the same text: a class counts what the reading that finds most finds
	read := func(text string, prose bool) {
		if text == "" {
			return
		}
		found := map[string]int{}
		s.scan(ctx, text, found)
		if prose {
			if n := rawLog(ctx, text, s); n > 0 {
				found[RawLog] = n
			}
		}
		for c, n := range found {
			counts[c] = max(counts[c], n)
		}
	}
	read(p.Text, true)
	for _, text := range p.Also {
		if !utf8.ValidString(text) {
			return unchecked(Unscannable, true)
		}
		read(text, true)
	}
	read(p.Fields, false)
	if ctx.Err() != nil {
		return unchecked(Error, false)
	}
	if p.Unread != "" {
		counts[p.Unread] = 1
	}
	base.Classes, base.Releasable = counts, counts[Error] == 0
	base.Checked = p.Unread == ""
	return s.verdict(base)
}

// scan counts the screener's and the address rules' finds in one text.
func (s *Settings) scan(ctx context.Context, text string, counts map[string]int) {
	hits := screenPass(ctx, text, s.deny, true)
	addrs := addressPass(ctx, text)
	if !isASCII(text) && ctx.Err() == nil {
		f := fold(text)
		back := func(in []hit) []hit {
			for i, h := range in {
				in[i].start, in[i].end = int(f.from[h.start]), int(f.to[h.end-1])
			}
			return in
		}
		hits = union(hits, back(screenPass(ctx, f.s, s.deny, true)))
		addrs = union(addrs, back(addressPass(ctx, f.s)))
	}
	for _, h := range hits {
		if !s.allowed[text[h.start:h.end]] && !s.allowed[h.value] {
			counts[typeNames[h.typ]]++
		}
	}
	for _, h := range addrs {
		if !s.allowed[text[h.start:h.end]] && !s.allowed[h.value] {
			counts[PrivateAddress]++
		}
	}
}
