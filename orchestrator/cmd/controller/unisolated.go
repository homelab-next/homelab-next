// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/homelab-next/homelab-next/orchestrator/internal/config"
)

// agentUnitPrefix names the unit launcher's units and users (ADR-0051 step 4): their presence
// marks a host set up for isolated sessions, where the development launcher never runs.
const agentUnitPrefix = "hnx-agent-"

// unisolatedServe is serve's bar on the development launcher (ADR-0051 decision 9): it runs
// every session as the controller's own user, so serve refuses it when the API is reachable
// beyond loopback, or on a host that has the unit launcher's units or users. root is where the
// host's /etc and unit directories are ("" is /).
func unisolatedServe(cfg config.Config, root string) error {
	if cfg.Runner.Kind != config.RunnerKindAgent || !cfg.Runner.Agent.Unisolated {
		return nil
	}
	if !loopbackOnly(cfg.HTTPAddr) {
		return fmt.Errorf("runner.agent.unisolated: the development launcher runs sessions as the controller's own user; serve refuses it with http_addr %q, which is reachable beyond loopback", cfg.HTTPAddr)
	}
	if root == "" {
		root = "/"
	}
	for _, d := range []string{"etc/systemd/system", "run/systemd/system", "usr/lib/systemd/system", "lib/systemd/system"} {
		entries, err := os.ReadDir(filepath.Join(root, d))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), agentUnitPrefix) {
				return fmt.Errorf("runner.agent.unisolated: this host has agent unit %s; serve refuses the development launcher on a host set up for isolated sessions", e.Name())
			}
		}
	}
	for _, db := range []string{"etc/passwd", "etc/group"} {
		if name, err := firstAgentEntry(filepath.Join(root, db)); err != nil {
			return err
		} else if name != "" {
			return fmt.Errorf("runner.agent.unisolated: this host has agent user or group %s; serve refuses the development launcher on a host set up for isolated sessions", name)
		}
	}
	return nil
}

// loopbackOnly: addr's host is a loopback address or localhost (an empty host listens everywhere).
func loopbackOnly(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// firstAgentEntry is the first name in a passwd/group file starting with the agent prefix; a
// missing file has none, an unreadable one is an error (the bar must not pass on a read failure).
func firstAgentEntry(path string) (string, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("runner.agent.unisolated: cannot read %s to check for agent users: %v", path, err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if name, _, _ := strings.Cut(sc.Text(), ":"); strings.HasPrefix(name, agentUnitPrefix) {
			return name, nil
		}
	}
	return "", sc.Err()
}
