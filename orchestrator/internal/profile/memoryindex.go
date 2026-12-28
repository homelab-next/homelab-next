// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"fmt"
	"regexp"
	"slices"
)

// MemoryIndex is what the controller expects of a profile's memory index file (ADR-0050 decision
// 6), as the compiled agent profile states it: a file naming anything else is left out.
type MemoryIndex struct {
	// Profile is the compiled agent profile's id (profile:<slug>); it names the file.
	Profile string `yaml:"profile"`
	// Digest is the compiled profile's digest.
	Digest string `yaml:"digest"`
	// Ceiling is the profile's TLP ceiling: clear, green, amber, amber+strict or red.
	Ceiling string `yaml:"ceiling"`
	// MaxBytes and MaxEntries are the profile's memory_index caps.
	MaxBytes   int `yaml:"max_bytes"`
	MaxEntries int `yaml:"max_entries"`
}

// The most a memory_index may state (homelabnext.agent.compiler.INDEX_CAPS).
const (
	MaxIndexBytes   = 65536
	MaxIndexEntries = 512
)

var (
	indexProfileRe = regexp.MustCompile(`^profile:[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)
	indexDigestRe  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	tlpLabels      = []string{"clear", "green", "amber", "amber+strict", "red"}
)

// cloudCeiling is the most a model role that leaves the lab may be sent (ADR-0033 decision 11).
// The controller knows no role table, so it holds the default: only a local_only profile may
// carry memory above it.
const cloudCeiling = "clear"

// TLPWithin reports whether label is a TLP label at or below ceiling.
func TLPWithin(label, ceiling string) bool {
	at, most := slices.Index(tlpLabels, label), slices.Index(tlpLabels, ceiling)
	return at >= 0 && at <= most
}

// Unusable says why the index of m may not go into a prompt of a profile whose local_only is
// localOnly, "" when it may: memory above what a cloud model may be sent, for a profile that can
// reach one. It does not fail a load: one agent's memory setting does not stop the controller.
func (m MemoryIndex) Unusable(localOnly bool) string {
	if m.Ceiling != cloudCeiling && !localOnly {
		return fmt.Sprintf("ceiling %q is above %q, the most a cloud model may be sent: the profile must be local_only", m.Ceiling, cloudCeiling)
	}
	return ""
}

func (m MemoryIndex) check() error {
	switch {
	case len(m.Profile) > 128 || !indexProfileRe.MatchString(m.Profile):
		return fmt.Errorf("profile %q is not a profile id (profile:<slug>)", m.Profile)
	case !indexDigestRe.MatchString(m.Digest):
		return fmt.Errorf("digest must be sha256:<64 hex digits>")
	case !slices.Contains(tlpLabels, m.Ceiling):
		return fmt.Errorf("ceiling %q: want one of %v", m.Ceiling, tlpLabels)
	case m.MaxBytes < 1 || m.MaxBytes > MaxIndexBytes:
		return fmt.Errorf("max_bytes must be 1..%d, got %d", MaxIndexBytes, m.MaxBytes)
	case m.MaxEntries < 1 || m.MaxEntries > MaxIndexEntries:
		return fmt.Errorf("max_entries must be 1..%d, got %d", MaxIndexEntries, m.MaxEntries)
	}
	return nil
}
