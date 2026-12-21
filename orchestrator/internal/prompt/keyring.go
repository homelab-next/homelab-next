// SPDX-License-Identifier: Apache-2.0

package prompt

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

// KeyringHead opens the key-ring block.
const KeyringHead = "[key-ring] "

const (
	keyringSchemaVersion = 1
	maxKeyringBytes      = 128 << 10
	maxHumanTextBytes    = 16 << 10
)

var keyringNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// keyringFile is the closed shape of <keyring_dir>/<agent_key>.<lane>.yaml (the overlay's
// generated key-ring files). It is read with unknown keys refused, so a changed shape is an error
// to fix and never a field silently dropped; only human_text reaches the prompt, the rest is what
// the generator's drift test holds equal to the profile and its grants.
type keyringFile struct {
	SchemaVersion int    `yaml:"schema_version"`
	AgentKey      string `yaml:"agent_key"`
	Lane          string `yaml:"lane"`
	ProfileID     string `yaml:"profile_id"`
	Toolset       string `yaml:"toolset"`
	LocalOnly     bool   `yaml:"local_only"`
	MCPServers    []struct {
		Name  string   `yaml:"name"`
		Kind  string   `yaml:"kind"`
		Tools []string `yaml:"tools"`
	} `yaml:"mcp_servers"`
	Lake struct {
		Schemas []string `yaml:"schemas"`
		Tables  []string `yaml:"tables"`
		MaxRows int      `yaml:"max_rows"`
		Timeout int      `yaml:"timeout_s"`
	} `yaml:"lake"`
	Vault struct {
		FindingsPrefix string   `yaml:"findings_prefix"`
		Readable       []string `yaml:"readable"`
		Writable       []string `yaml:"writable"`
	} `yaml:"vault"`
	Repo struct {
		Files    []string `yaml:"files"`
		Prefixes []string `yaml:"prefixes"`
	} `yaml:"repo"`
	Cannot    []string `yaml:"cannot"`
	Systems   []string `yaml:"systems"`
	HumanText string   `yaml:"human_text"`
}

// LoadKeyring reads and strictly validates the key-ring file of an agent key and lane in dir and
// returns its human_text. The file must be a regular file (never a link) of at most 128 KiB, the
// closed shape above, schema_version 1, with agent_key and lane equal to the ones asked for, and
// a human_text that is non-empty, at most 16 KiB and free of control characters other than
// newlines.
func LoadKeyring(dir, agentKey, lane string) (string, error) {
	if !keyringNameRe.MatchString(agentKey) {
		return "", fmt.Errorf("agent key %q is not a plain key", agentKey)
	}
	if lane != "real" && lane != "shadow" {
		return "", fmt.Errorf("lane %q: want real or shadow", lane)
	}
	path := filepath.Join(dir, agentKey+"."+lane+".yaml")
	data, err := readKeyringFile(path)
	if err != nil {
		return "", err
	}
	var k keyringFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&k); err != nil {
		return "", fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("%s: more than one YAML document", filepath.Base(path))
	}
	switch {
	case k.SchemaVersion != keyringSchemaVersion:
		return "", fmt.Errorf("%s: schema_version %d: want %d", filepath.Base(path), k.SchemaVersion, keyringSchemaVersion)
	case k.AgentKey != agentKey || k.Lane != lane:
		return "", fmt.Errorf("%s: holds agent_key %q lane %q", filepath.Base(path), k.AgentKey, k.Lane)
	case strings.TrimSpace(k.HumanText) == "":
		return "", fmt.Errorf("%s: human_text is empty", filepath.Base(path))
	case len(k.HumanText) > maxHumanTextBytes:
		return "", fmt.Errorf("%s: human_text is %d bytes, over %d", filepath.Base(path), len(k.HumanText), maxHumanTextBytes)
	}
	for _, r := range k.HumanText {
		if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == ' ' || r == ' ') {
			return "", fmt.Errorf("%s: human_text holds a control character", filepath.Base(path))
		}
	}
	return strings.TrimSpace(k.HumanText), nil
}

func readKeyringFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", filepath.Base(path))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyringBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxKeyringBytes {
		return nil, fmt.Errorf("%s: larger than %d bytes", filepath.Base(path), maxKeyringBytes)
	}
	return data, nil
}

// Keyring is the [key-ring] block of a run, or "" when dir is "" or the file cannot be used: a
// missing or invalid file logs a notice through logf (nil: silent) and never fails a dispatch.
func Keyring(dir, agentKey, lane string, logf func(format string, args ...any)) string {
	if dir == "" {
		return ""
	}
	text, err := LoadKeyring(dir, agentKey, lane)
	if err != nil {
		if logf != nil {
			logf("prompt: no key-ring block for agent=%s lane=%s: %v", agentKey, lane, err)
		}
		return ""
	}
	return KeyringHead + text
}
