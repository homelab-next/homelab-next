// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// SpecVersion is the session spec's version (schemas/runner/session.schema.json) and
// SpecVersionPack the one that names the recorded pack (ADR-0068 decision 13), written only for a
// provider that claims that contract version.
const (
	SpecVersion     = "1.0"
	SpecVersionPack = "1.1"
)

// GrantsVersion is the grants file's version (schemas/runner/grants.schema.json).
const GrantsVersion = "1.0"

// maxSpecSeconds is the session spec's bound on timeout_s and stall_timeout_s.
const maxSpecSeconds = 86400

var (
	runIDRe     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	slugRe      = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)
	tagRe       = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)
	traceRe     = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)
	gatewayRe   = regexp.MustCompile(`^https?://[a-z0-9.-]+(:[0-9]{1,5})?/?$`)
	packIDRe    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	commandRe   = regexp.MustCompile(`^/[^\x00-\x1f]+$`)
	envNameRe   = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	runTokenSet = []string{runner.RunTokenGateway, runner.RunTokenBroker}
)

// spec is the session spec (ADR-0051 decision 2): closed, no secret, no inline prompt, no server
// command, no engine URL.
type spec struct {
	SpecVersion string      `json:"spec_version"`
	RunID       string      `json:"run_id"`
	AgentKey    string      `json:"agent_key"`
	Lane        string      `json:"lane"`
	Prompt      specPrompt  `json:"prompt"`
	Toolsets    []string    `json:"toolsets"`
	Servers     []string    `json:"servers"`
	Target      specTarget  `json:"target"`
	Limits      specLimits  `json:"limits"`
	GatewayTag  string      `json:"gateway_tag"`
	Trace       string      `json:"trace"`
	Budgets     *specBudget `json:"budgets,omitempty"`
	Credentials specCreds   `json:"credentials"`
	Pack        *specPack   `json:"pack,omitempty"` // 1.1
}

type specPack struct {
	Credential string `json:"credential"`
	ID         string `json:"id"`
}

type specPrompt struct {
	Credential string `json:"credential"`
}

type specTarget struct {
	GatewayURL string `json:"gateway_url"`
	ModelRole  string `json:"model_role"`
	Cloud      bool   `json:"cloud"`
}

type specLimits struct {
	TimeoutS      float64 `json:"timeout_s"`
	StallTimeoutS float64 `json:"stall_timeout_s"`
	MaxTurns      int     `json:"max_turns"`
	Liveness      string  `json:"liveness"`
}

type specBudget struct {
	InputTokens  *int64   `json:"input_tokens,omitempty"`
	OutputTokens *int64   `json:"output_tokens,omitempty"`
	CostUSD      *float64 `json:"cost_usd,omitempty"`
	ToolCalls    *int64   `json:"tool_calls,omitempty"`
}

type specCreds struct {
	GatewayKey string            `json:"gateway_key"`
	RunTokens  map[string]string `json:"run_tokens,omitempty"`
}

// grantsFile is the grants file 1.0 (ADR-0051 decision 3). Under the development launcher the
// controller writes it from its own render into the run's directory; under the unit launcher the
// deploy renders it beside the unit template.
type grantsFile struct {
	GrantsVersion string                 `json:"grants_version"`
	Profile       string                 `json:"profile"`
	ProfileDigest string                 `json:"profile_digest"`
	Servers       map[string]grantServer `json:"servers"`
}

type grantServer struct {
	Kind      string            `json:"kind"`
	Transport string            `json:"transport"`
	Locality  string            `json:"locality"`
	Command   string            `json:"command,omitempty"`
	Args      []string          `json:"args,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	URL       string            `json:"url,omitempty"`
}

// grantURLRe is the grants file's url pattern (schemas/runner/grants.schema.json).
var grantURLRe = regexp.MustCompile(`^https?://[a-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._/-]*)?$`)

// networkGrant is a network server (runner.Server.URL) as the grants file holds it, and the
// addresses its catalog kind declares. It refuses one with no declared address, or with an
// address that is not one plain address: a run's unit allows addresses only (ADR-0051 decision
// 7), so a server without one could never be reached, and nothing may widen the list to a name
// or a range. The addresses are the unit's, not the file's: the body is given the URL alone.
func networkGrant(kind string, sv runner.Server) (grantServer, []netip.Addr, error) {
	if len(sv.URL) > 256 || !grantURLRe.MatchString(sv.URL) {
		return grantServer{}, nil, errors.New("its url is not http(s)://host[:port][/path]")
	}
	if sv.Command != "" || len(sv.Args) > 0 || len(sv.Env) > 0 {
		return grantServer{}, nil, errors.New("a network server has no command, args or env")
	}
	if len(sv.Addresses) == 0 {
		return grantServer{}, nil, errors.New("a network server with no declared address: a run reaches only the addresses its catalog kind declares")
	}
	addrs := make([]netip.Addr, 0, len(sv.Addresses))
	for _, a := range sv.Addresses {
		if !a.IsValid() || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
			return grantServer{}, nil, errors.New("a declared address is not one plain address")
		}
		addrs = append(addrs, a.Unmap())
	}
	return grantServer{Kind: kind, Transport: "http", Locality: "non-local", URL: sv.URL}, addrs, nil
}

// errRefused marks a session the launcher refuses before it starts anything: Internal.
var errRefused = errors.New("agent runner: refused before start")

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errRefused, fmt.Sprintf(format, a...))
}

// buildSpec is s as the contract's session spec, or why it cannot be one. limits are what the
// launcher enforces (the attempt's ceiling with no Timeout of its own is ceiling).
func (r *Runner) buildSpec(s runner.Session, ceiling time.Duration) (*spec, error) {
	if !runIDRe.MatchString(s.RunID) {
		return nil, refuse("the run id is not 32 lower-case hex digits")
	}
	if !slugRe.MatchString(s.AgentKey) || len(s.AgentKey) > 64 {
		return nil, refuse("the agent key %q is not a slug", s.AgentKey)
	}
	lane := s.Lane
	switch lane {
	case "":
		lane = runner.LaneReal
	case runner.LaneReal, runner.LaneShadow:
	default:
		return nil, refuse("lane %q", s.Lane)
	}
	for _, t := range s.Toolsets {
		if !slugRe.MatchString(t) || len(t) > 64 {
			return nil, refuse("toolset %q is not a slug", t)
		}
	}
	toolsets := slices.Compact(slices.Sorted(slices.Values(s.Toolsets)))
	// a memory pass holds nothing: no toolset, and the empty server set, never the runner's own
	if s.Purpose != "" && (!slices.Equal(toolsets, []string{runner.NoTools}) || s.Servers == nil || len(s.Servers) > 0) {
		return nil, refuse("a session with a purpose takes the toolset %q alone and an empty server set", runner.NoTools)
	}
	// the explicit "no tools" (runner.NoTools) is no toolset: the spec carries none, and the body
	// then enables none and starts no server
	if i := slices.Index(toolsets, runner.NoTools); i >= 0 {
		if len(toolsets) > 1 || len(s.Servers) > 0 {
			return nil, refuse("toolset %q means no tools: it cannot be listed with a toolset or a server", runner.NoTools)
		}
		toolsets = []string{}
	}
	servers := make([]string, 0, len(s.Servers))
	for id := range s.Servers {
		if !slugRe.MatchString(id) || len(id) > 64 {
			return nil, refuse("server id %q is not a slug", id)
		}
		servers = append(servers, id)
	}
	sort.Strings(servers)
	if len(toolsets) > 64 || len(servers) > 64 {
		return nil, refuse("more than 64 toolsets or servers")
	}
	role := s.Target.Home
	if !slugRe.MatchString(role) || len(role) > 64 {
		return nil, refuse("the backend's home %q is not a model role (a slug) the gateway serves", role)
	}
	if s.GatewayTag == "" || !tagRe.MatchString(s.GatewayTag) {
		return nil, refuse("the gateway tag %q", s.GatewayTag)
	}
	trace := s.Trace
	if trace == "" {
		trace = freshTrace()
	} else if !traceRe.MatchString(trace) || trace[3:35] == zeros(32) || trace[36:52] == zeros(16) {
		return nil, refuse("the trace is not a traceparent")
	}
	liveness := s.Limits.Liveness
	if liveness == "" {
		liveness = "cpu"
	}
	if liveness != "cpu" && liveness != "progress" {
		return nil, refuse("liveness %q", s.Limits.Liveness)
	}
	stall := s.Limits.StallTimeout.Seconds()
	if stall < 0 || stall > maxSpecSeconds || (stall > 0 && s.Limits.StallTimeout < r.minStall()) {
		return nil, refuse("stall_timeout_s %.2f: it must be 0 or at least %.2f (twice the gateway wait and a poll)", stall, r.minStall().Seconds())
	}
	if s.Limits.MaxTurns < 0 || s.Limits.MaxTurns > 10000 {
		return nil, refuse("max_turns %d", s.Limits.MaxTurns)
	}
	timeout := min(ceiling.Seconds(), maxSpecSeconds)
	if timeout <= 0 {
		return nil, refuse("no ceiling")
	}
	creds := specCreds{GatewayKey: runner.CredentialGatewayKey}
	for _, c := range s.Credentials {
		if c != runner.CredentialGatewayKey {
			return nil, refuse("credential %q is not one the contract names", c)
		}
	}
	for _, t := range s.RunTokens {
		if !slices.Contains(runTokenSet, t) {
			return nil, refuse("run token %q is not one the contract names", t)
		}
		if creds.RunTokens == nil {
			creds.RunTokens = map[string]string{}
		}
		creds.RunTokens[t[len("run-token-"):]] = t
	}
	sp := &spec{
		SpecVersion: SpecVersion,
		RunID:       s.RunID,
		AgentKey:    s.AgentKey,
		Lane:        lane,
		Prompt:      specPrompt{Credential: "prompt"},
		Toolsets:    toolsets,
		Servers:     servers,
		Target:      specTarget{GatewayURL: r.cfg.GatewayURL, ModelRole: role, Cloud: s.Target.Cloud},
		Limits: specLimits{
			TimeoutS: math.Round(timeout*1000) / 1000, StallTimeoutS: stall,
			MaxTurns: s.Limits.MaxTurns, Liveness: liveness,
		},
		GatewayTag:  s.GatewayTag,
		Trace:       trace,
		Credentials: creds,
	}
	if b := s.Budgets; !b.IsZero() {
		if b.InputTokens < 0 || b.OutputTokens < 0 || b.ToolCalls < 0 || b.CostUSD < 0 || math.IsNaN(b.CostUSD) || math.IsInf(b.CostUSD, 0) {
			return nil, refuse("a negative or non-finite budget")
		}
		sb := &specBudget{}
		if b.InputTokens > 0 {
			sb.InputTokens = &b.InputTokens
		}
		if b.OutputTokens > 0 {
			sb.OutputTokens = &b.OutputTokens
		}
		if b.ToolCalls > 0 {
			sb.ToolCalls = &b.ToolCalls
		}
		if b.CostUSD > 0 {
			sb.CostUSD = &b.CostUSD
		}
		sp.Budgets = sb
	}
	if r.cfg.ContractVersion == SpecVersionPack && s.Pack != nil {
		sp.SpecVersion, sp.Pack = SpecVersionPack, &specPack{Credential: CredentialPack, ID: s.Pack.ID}
	}
	// The launcher is trusted and the spec is its own: its gateway is the pinned one by
	// construction. The checks stay, so a change that let a session choose it fails here
	// (ADR-0051 decision 2).
	if err := r.checkSpec(sp); err != nil {
		return nil, err
	}
	return sp, nil
}

// checkSpec holds a session spec to the launcher's rules, whoever wrote it: the launcher's own
// (buildSpec) or the agent-runner suite's (RunPrepared). The gateway must be the pinned one.
func (r *Runner) checkSpec(sp *spec) error {
	switch {
	case sp.SpecVersion != SpecVersion && (sp.SpecVersion != SpecVersionPack || r.cfg.ContractVersion != SpecVersionPack):
		return refuse("spec_version %q", sp.SpecVersion)
	case sp.Pack != nil && (sp.SpecVersion != SpecVersionPack || sp.Pack.Credential != CredentialPack || !packIDRe.MatchString(sp.Pack.ID)):
		return refuse("the pack is not a spec 1.1's credential named %s with a digest", CredentialPack)
	case !runIDRe.MatchString(sp.RunID):
		return refuse("the run id is not 32 lower-case hex digits")
	case !slugRe.MatchString(sp.AgentKey) || len(sp.AgentKey) > 64:
		return refuse("the agent key %q is not a slug", sp.AgentKey)
	case sp.Lane != runner.LaneReal && sp.Lane != runner.LaneShadow:
		return refuse("lane %q", sp.Lane)
	case sp.Prompt.Credential != "prompt":
		return refuse("the prompt is not the credential named prompt")
	case len(sp.Toolsets) > 64 || len(sp.Servers) > 64:
		return refuse("more than 64 toolsets or servers")
	case sp.Target.GatewayURL != r.cfg.GatewayURL:
		return refuse("the session spec names a gateway other than the pinned one")
	case !slugRe.MatchString(sp.Target.ModelRole) || len(sp.Target.ModelRole) > 64:
		return refuse("model role %q is not a slug", sp.Target.ModelRole)
	case sp.GatewayTag == "" || !tagRe.MatchString(sp.GatewayTag):
		return refuse("the gateway tag %q", sp.GatewayTag)
	case !traceRe.MatchString(sp.Trace) || sp.Trace[3:35] == zeros(32) || sp.Trace[36:52] == zeros(16):
		return refuse("the trace is not a traceparent")
	case sp.Limits.Liveness != "cpu" && sp.Limits.Liveness != "progress":
		return refuse("liveness %q", sp.Limits.Liveness)
	case sp.Limits.MaxTurns < 0 || sp.Limits.MaxTurns > 10000:
		return refuse("max_turns %d", sp.Limits.MaxTurns)
	case !(sp.Limits.TimeoutS > 0) || sp.Limits.TimeoutS > maxSpecSeconds:
		return refuse("timeout_s %v", sp.Limits.TimeoutS)
	case sp.Credentials.GatewayKey != runner.CredentialGatewayKey:
		return refuse("the gateway key is not the credential named %s", runner.CredentialGatewayKey)
	}
	for _, x := range append(slices.Clone(sp.Toolsets), sp.Servers...) {
		if !slugRe.MatchString(x) || len(x) > 64 {
			return refuse("toolset or server id %q is not a slug", x)
		}
	}
	stall := sp.Limits.StallTimeoutS
	if stall < 0 || stall > maxSpecSeconds || (stall > 0 && time.Duration(stall*float64(time.Second)) < r.minStall()) {
		return refuse("stall_timeout_s %.2f: it must be 0 or at least %.2f (twice the gateway wait and a poll)", stall, r.minStall().Seconds())
	}
	for k, v := range sp.Credentials.RunTokens {
		if !slices.Contains(runTokenSet, v) || v != "run-token-"+k {
			return refuse("run token %q: %q is not one the contract names", k, v)
		}
	}
	if b := sp.Budgets; b != nil {
		for _, n := range []*int64{b.InputTokens, b.OutputTokens, b.ToolCalls} {
			if n != nil && *n < 0 {
				return refuse("a negative budget")
			}
		}
		if c := b.CostUSD; c != nil && (*c < 0 || math.IsNaN(*c) || math.IsInf(*c, 0)) {
			return refuse("a negative or non-finite budget")
		}
	}
	return nil
}

// buildGrants is the grants file for s's servers and its pin ("sha256:<hex>"). Each server's
// locality is non-local: the controller's catalog does not record one, and a server the render
// cannot place never receives the trace (ADR-0051 decision 3). The profile digest is the digest of
// the servers rendered for this run: under this launcher the file is written per run, so it
// cannot be stale.
func buildGrants(s runner.Session) ([]byte, string, error) {
	g := grantsFile{GrantsVersion: GrantsVersion, Profile: s.AgentKey, Servers: map[string]grantServer{}}
	for id, sv := range s.Servers {
		kind := sv.Kind
		if kind == "" {
			kind = id
		}
		if !slugRe.MatchString(kind) || len(kind) > 64 {
			return nil, "", refuse("server %s: kind %q is not a slug", id, kind)
		}
		if sv.URL != "" {
			// the development launcher confines nothing: the addresses are checked, not enforced
			ng, _, err := networkGrant(kind, sv)
			if err != nil {
				return nil, "", refuse("server %s: %v", id, err)
			}
			g.Servers[id] = ng
			continue
		}
		if !commandRe.MatchString(sv.Command) || len(sv.Command) > 512 || len(sv.Args) > 64 {
			return nil, "", refuse("server %s: the command is not an absolute path, or too long", id)
		}
		for _, a := range sv.Args {
			if len(a) > 512 {
				return nil, "", refuse("server %s: an argument is over 512 bytes", id)
			}
		}
		for k, v := range sv.Env {
			if !envNameRe.MatchString(k) || len(v) > 512 {
				return nil, "", refuse("server %s: env %q", id, k)
			}
		}
		g.Servers[id] = grantServer{Kind: kind, Transport: "stdio", Locality: "non-local", Command: sv.Command, Args: sv.Args, Env: sv.Env}
	}
	servers, err := json.Marshal(g.Servers)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(servers)
	g.ProfileDigest = "sha256:" + hex.EncodeToString(sum[:])
	data, err := json.Marshal(g)
	if err != nil {
		return nil, "", err
	}
	pin := sha256.Sum256(data)
	return data, "sha256:" + hex.EncodeToString(pin[:]), nil
}

func zeros(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = '0'
	}
	return string(b)
}

// freshTrace is a new traceparent: a session whose run has no minted trace yet (ADR-0047 step 6
// mints and stores it) still carries one on every call.
func freshTrace() string {
	var b [24]byte
	for {
		_, _ = rand.Read(b[:])
		t, s := hex.EncodeToString(b[:16]), hex.EncodeToString(b[16:])
		if t != zeros(32) && s != zeros(16) {
			return "00-" + t + "-" + s + "-01"
		}
	}
}
