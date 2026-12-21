// SPDX-License-Identifier: Apache-2.0

package lessons

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	maxProfileSystemsBytes = 256 << 10
	maxSystemsPerProfile   = 64
)

var (
	agentKeyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	systemIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$`)
)

// LoadProfileSystems reads the profile systems file (profile_systems_file): a mapping `profiles:`
// from an agent key to the canonical systems it works on. It is strict: another top-level key, a
// bad agent key or system id, a repeated key or a system listed twice is an error. The result is
// keyed by agent key; a key not listed has no systems.
func LoadProfileSystems(path string) (map[string][]string, error) {
	data, err := readBounded(path, maxProfileSystemsBytes)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Profiles map[string][]string `yaml:"profiles"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("empty file: want a `profiles:` mapping")
		}
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("more than one YAML document")
	}
	if doc.Profiles == nil {
		return nil, errors.New("no `profiles:` mapping")
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	if err := uniqueKeys(&root); err != nil {
		return nil, err
	}
	for key, systems := range doc.Profiles {
		if !agentKeyRe.MatchString(key) {
			return nil, fmt.Errorf("profiles: agent key %q is not a lower-case key", clip(key))
		}
		if len(systems) > maxSystemsPerProfile {
			return nil, fmt.Errorf("profiles.%s: more than %d systems", key, maxSystemsPerProfile)
		}
		seen := map[string]bool{}
		for _, sy := range systems {
			if !systemIDRe.MatchString(sy) || strings.TrimSpace(sy) != sy {
				return nil, fmt.Errorf("profiles.%s: system %q is not a system id", key, clip(sy))
			}
			if seen[strings.ToLower(sy)] {
				return nil, fmt.Errorf("profiles.%s: system %q is listed twice", key, sy)
			}
			seen[strings.ToLower(sy)] = true
		}
	}
	return doc.Profiles, nil
}
