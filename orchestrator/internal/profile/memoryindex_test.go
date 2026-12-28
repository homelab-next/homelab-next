// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// prompt_context.memory_index is held to its forms at load, and a resolved profile is a copy.
func TestLoadRegistry_MemoryIndex(t *testing.T) {
	good := map[string]string{"profile": "profile:watcher", "digest": "sha256:" + strings.Repeat("a", 64),
		"ceiling": "amber+strict", "max_bytes": "65536", "max_entries": "512"}
	local := "true"
	load := func(change map[string]string) (*Registry, error) {
		body := "agent_key: watcher\nlocal_only: " + local + "\nprompt_context:\n  memory_index:\n"
		for k, v := range good {
			if c, ok := change[k]; ok {
				v = c
			}
			body += "    " + k + ": " + v + "\n"
		}
		dir := t.TempDir()
		writePCFile(t, filepath.Join(dir, "watcher.yaml"), body)
		return LoadRegistry(dir, pcOptions(""))
	}
	reg, err := load(nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := reg.Resolve("watcher")
	if err != nil {
		t.Fatal(err)
	}
	if m := p.PromptContext.MemoryIndex; m == nil || m.Profile != "profile:watcher" || m.MaxEntries != 512 {
		t.Fatalf("memory_index = %+v", m)
	}
	p.PromptContext.MemoryIndex.MaxBytes = 1
	if again, _ := reg.Resolve("watcher"); again.PromptContext.MemoryIndex.MaxBytes != 65536 {
		t.Error("a resolved profile shares its memory_index with the registry")
	}
	for name, change := range map[string]map[string]string{
		"profile":     {"profile": "profile:../x"},
		"no kind":     {"profile": "watcher"},
		"digest":      {"digest": "sha256:ab"},
		"ceiling":     {"ceiling": "white"},
		"bytes zero":  {"max_bytes": "0"},
		"bytes over":  {"max_bytes": "65537"},
		"entries":     {"max_entries": "513"},
		"no entries":  {"max_entries": "0"},
		"unknown key": {"max_entries": "1\n    tail: keys"},
	} {
		if _, err := load(change); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
	// memory above what a cloud model may be sent loads all the same: the prompt leaves the index
	// out and the load names the profile
	local = "false"
	for _, ceiling := range []string{"green", "amber", "amber+strict", "red"} {
		reg, err := load(map[string]string{"ceiling": ceiling})
		if err != nil {
			t.Fatalf("%s: %v", ceiling, err)
		}
		p, _ := reg.Resolve("watcher")
		if p.PromptContext.MemoryIndex.Unusable(p.LocalOnly) == "" || !noticed(reg) {
			t.Errorf("%s without local_only: %v", ceiling, reg.Notices())
		}
	}
	reg, err = load(map[string]string{"ceiling": "clear"})
	if err != nil || noticed(reg) {
		t.Errorf("clear without local_only: %v", err)
	}
}

func noticed(reg *Registry) bool {
	return slices.ContainsFunc(reg.Notices(), func(n string) bool { return strings.Contains(n, "memory index of watcher is left out") })
}
