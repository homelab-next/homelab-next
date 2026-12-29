// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	agentrunner "github.com/homelab-next/homelab-next/orchestrator/internal/runner/agent"
)

// runtimeGrace is how far past the controller's ceiling a run unit's RuntimeMaxSec= backstop is.
const runtimeGrace = 5 * time.Minute

// agentUnits is `controller agent-units --config FILE --out DIR [--check]` (`hnx gen agent-units`,
// ADR-0051 decisions 3 and 7): from the configuration's compiled profiles and grants catalog, each
// profile's unit template hnx-agent-<slug>@.service and grants file, and the one polkit rule, under
// DIR as they install under / (DIR / is the host itself). Under runner.kind profile it renders the
// agent runner's profiles only (decision 18): a profile the exec runner runs gets no template, no
// grants file and no name in the polkit rule. The deploy runs it as root; as root it
// gives each grants file to its profile's group. --check renders and compares with what is under
// DIR, writing nothing: exit 1 lists every file that differs or is missing.
func agentUnits(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("controller agent-units", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "the controller's configuration (required)")
	out := fs.String("out", "", "the directory the files go under, as under / (required)")
	checkOnly := fs.Bool("check", false, "compare with what is under --out; write nothing")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *out == "" {
		fmt.Fprintln(stderr, "usage: controller agent-units --config FILE --out DIR [--check]")
		return exitUsage
	}
	s, problems := loadSite(*cfgPath)
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(stderr, "controller agent-units:", oneLine(p.Error()))
		}
		return exitProblem
	}
	files, err := renderAgentUnits(s, unitResolver)
	if err != nil {
		fmt.Fprintln(stderr, "controller agent-units:", oneLine(err.Error()))
		return exitProblem
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	if *checkOnly {
		var drift []string
		for _, p := range paths {
			have, err := os.ReadFile(filepath.Join(*out, p))
			if err != nil || !bytes.Equal(have, files[p].Data) {
				drift = append(drift, p)
			}
		}
		for _, p := range drift {
			fmt.Fprintf(stdout, "%s: differs from the render (re-render: hnx gen agent-units)\n", p)
		}
		if len(drift) > 0 {
			return exitProblem
		}
		fmt.Fprintf(stdout, "agent units ok: %d files\n", len(paths))
		return exitOK
	}
	root := os.Geteuid() == 0
	for _, p := range paths {
		f := files[p]
		dst := filepath.Join(*out, p)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			fmt.Fprintln(stderr, "controller agent-units:", err)
			return exitProblem
		}
		if err := writeRendered(dst, f, root); err != nil {
			fmt.Fprintln(stderr, "controller agent-units:", oneLine(err.Error()))
			return exitProblem
		}
		fmt.Fprintln(stdout, p)
	}
	return exitOK
}

// writeRendered replaces dst with f atomically, with f's mode; as root, owned by root and f's
// group.
func writeRendered(dst string, f agentrunner.RenderedFile, asRoot bool) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".agent-units-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(f.Data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if asRoot && f.Group != "" {
		g, err := user.LookupGroup(f.Group)
		if err != nil {
			return fmt.Errorf("%s: group %s: %v (create the agent users first: the agent_users role)", dst, f.Group, err)
		}
		gid, _ := strconv.Atoi(g.Gid)
		if err := os.Chown(tmp.Name(), 0, gid); err != nil {
			return err
		}
	}
	if err := os.Chmod(tmp.Name(), os.FileMode(f.Mode)); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

// addrResolver resolves the gateway's host at render (a seam for the tests).
// unitResolver resolves the gateway's host for IPAddressAllow= (a seam for the tests).
var unitResolver addrResolver = net.DefaultResolver

type addrResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// renderAgentUnits is the site's render: each profile's servers in both lanes, rendered by the
// grants catalog as a job's are, and the runner's body, gateway and limits.
func renderAgentUnits(s *site, res addrResolver) (map[string]agentrunner.RenderedFile, error) {
	a := s.cfg.Runner.Agent
	if !s.cfg.Runner.UsesAgent() || a.Launcher != agentrunner.LauncherUnit {
		return nil, errors.New("the agent runner (runner.kind agent or profile) with runner.agent.launcher unit is what agent units are rendered for")
	}
	u := a.Unit.WithDefaults()
	gw, err := url.Parse(a.GatewayURL)
	if err != nil || gw.Hostname() == "" {
		return nil, fmt.Errorf("runner.agent.gateway_url %q", a.GatewayURL)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addrs, err := res.LookupNetIP(ctx, "ip", gw.Hostname())
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("runner.agent.gateway_url: %s does not resolve, and IPAddressAllow= is rendered from addresses (fail closed): %v", gw.Hostname(), err)
	}
	var resolvers []netip.Addr
	for _, r := range u.ResolverAddresses {
		ip, err := netip.ParseAddr(r)
		if err != nil {
			return nil, fmt.Errorf("runner.agent.unit.resolver_addresses: %q is not an address", r)
		}
		resolvers = append(resolvers, ip)
	}
	ceiling := time.Duration(max(s.cfg.Runner.TimeoutSeconds, s.cfg.Runner.JobTimeoutSeconds)) * time.Second
	if ceiling <= 0 {
		ceiling = agentrunner.DefaultCeiling
	}
	rc := agentrunner.RenderConfig{
		ControllerUser: u.ControllerUser, Body: a.Body, GatewayURL: a.GatewayURL, GatewayAddrs: addrs,
		ResolverAddrs: resolvers, InputRoot: u.InputRoot, OutputRoot: u.OutputRoot, ConfigRoot: u.ConfigRoot,
		CredStore: u.CredStore, MemoryMax: u.MemoryMax, TasksMax: u.TasksMax, CPUQuota: u.CPUQuota,
		RuntimeMax: ceiling + runtimeGrace, ActivityToken: u.ActivityToken,
		PackInput: a.ContractVersion == agentrunner.SpecVersionPack,
	}
	if r := s.cfg.RunPack; r != nil {
		rc.Pack = &agentrunner.PackUnit{User: r.User, Command: r.Command, RecordsDir: r.RecordsDir, Limit: r.Limit(),
			ReportCommand: r.ReportCommand, RetireCommand: r.RetireCommand(), KeepDays: r.Keep(), ReportLimit: r.ReportLimit()}
	}
	var profiles []agentrunner.UnitProfile
	for _, p := range agentProfiles(s.cfg, s.profiles.All()) {
		up := agentrunner.UnitProfile{Slug: p.AgentKey, Revision: p.Revision}
		if s.catalog != nil {
			if up.Real, err = laneServers(s, p, false); err != nil {
				return nil, err
			}
			if up.Shadow, err = laneServers(s, p, true); err != nil {
				return nil, err
			}
		} else if !p.Grants.IsZero() {
			return nil, fmt.Errorf("profile %s grants servers and the configuration names no grants_catalog", p.AgentKey)
		}
		profiles = append(profiles, up)
	}
	return agentrunner.RenderUnits(rc, profiles)
}

func laneServers(s *site, p *profile.Profile, shadow bool) (map[string]runner.Server, error) {
	servers, err := s.catalog.Render(p.Grants.Lane(shadow), p.GrantOwner(shadow))
	if err != nil {
		return nil, fmt.Errorf("profile %s: %w", p.AgentKey, err)
	}
	return servers, nil
}
