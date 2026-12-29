// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/grants"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// What the deploy renders for the unit launcher (ADR-0051 decisions 3, 7 and 8; `controller
// agent-units`, which `hnx gen agent-units` runs as root): per compiled profile, a unit template
// and a grants file, and one polkit rule for them all. The template fixes what runs as the
// profile's user; the controller can only start and stop its instances.

// MaxUserName is the longest user name the profile's user may have (useradd's limit, and the
// broker manifest's callers.user pattern): hnx-agent-<slug> must fit.
const MaxUserName = 32

// The rendered files' paths, relative to the render's root: the deploy installs each under /.
const (
	RenderSystemdDir = "etc/systemd/system"
	RenderPolkitRule = "etc/polkit-1/rules.d/50-hnx-agent-runs.rules"
)

// UnitProfile is one compiled profile as the render sees it.
type UnitProfile struct {
	Slug string
	// Revision identifies the profile's compiled form (the controller's profile revision).
	Revision string
	// Real and Shadow are the profile's servers per lane, as the controller renders them for a
	// job (grants.Catalog.Render).
	Real, Shadow map[string]runner.Server
}

// RenderConfig is everything the templates fix at deploy.
type RenderConfig struct {
	// ControllerUser is the polkit rule's one subject.
	ControllerUser string
	// Body is the provider's runner body (its manifest's), the template's ExecStart.
	Body []string
	// GatewayURL is the pinned gateway ($HNX_GATEWAY_URL); GatewayAddrs its addresses, resolved
	// at render (a name that does not resolve fails the render).
	GatewayURL   string
	GatewayAddrs []netip.Addr
	// ResolverAddrs are allowed too when the body resolves names itself (decision 7), and
	// nothing else.
	ResolverAddrs []netip.Addr
	// ActivityToken adds the sealed "activity-token" credential to every unit (the runner body's
	// bearer token for the status hub's push ingest; unit.go: CredentialActivityToken).
	ActivityToken bool
	InputRoot     string
	OutputRoot    string
	ConfigRoot    string
	CredStore     string
	// PackInput also loads the input "pack", for a provider that claims contract 1.1.
	PackInput bool
	// MemoryMax, TasksMax and CPUQuota are each run's limits; RuntimeMax the backstop, a grace
	// past the controller's ceiling (decision 7).
	MemoryMax  string
	TasksMax   int
	CPUQuota   string
	RuntimeMax time.Duration
	// Pack adds the run pack's helper unit and its line of the polkit rule (ADR-0068); nil: none.
	Pack *PackUnit
}

// RenderedFile is one file of the render: its bytes, mode, and the group that owns it ("" root).
type RenderedFile struct {
	Data  []byte
	Mode  uint32
	Group string
}

var (
	memoryRe = regexp.MustCompile(`^[1-9][0-9]{0,12}[KMGT]?$`)
	quotaRe  = regexp.MustCompile(`^[1-9][0-9]{0,4}%$`)
	userRe   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// UserOf is a profile's system user and group (ADR-0045 decision 7).
func UserOf(slug string) string { return UnitPrefix + slug }

// RenderUnits renders every profile's template and grants file and the polkit rule, by path
// relative to the root the deploy installs them under. It fails closed: a slug whose user would
// not fit, a server whose environment the MCP catalog refuses, a server granted differently in
// the two lanes, a gateway with no address.
func RenderUnits(cfg RenderConfig, profiles []UnitProfile) (map[string]RenderedFile, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	if len(profiles) == 0 {
		return nil, errors.New("agent-units: no compiled profiles to render")
	}
	out := map[string]RenderedFile{}
	var slugs []string
	for _, p := range profiles {
		if !slugRe.MatchString(p.Slug) || len(UserOf(p.Slug)) > MaxUserName {
			return nil, fmt.Errorf("agent-units: profile %q: its user %s must be a slug of at most %d characters", p.Slug, UserOf(p.Slug), MaxUserName)
		}
		if slices.Contains(slugs, p.Slug) {
			return nil, fmt.Errorf("agent-units: profile %s given twice", p.Slug)
		}
		slugs = append(slugs, p.Slug)
		grants, serverAddrs, err := renderGrants(p)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(grants)
		out[filepath.Join(strings.TrimPrefix(cfg.ConfigRoot, "/"), p.Slug, "grants.json")] = RenderedFile{Data: grants, Mode: 0o640, Group: UserOf(p.Slug)}
		tmpl, err := renderTemplate(cfg, p.Slug, "sha256:"+hex.EncodeToString(sum[:]), serverAddrs)
		if err != nil {
			return nil, err
		}
		out[filepath.Join(RenderSystemdDir, UnitPrefix+p.Slug+"@.service")] = RenderedFile{Data: tmpl, Mode: 0o644}
	}
	slices.Sort(slugs)
	if cfg.Pack != nil {
		unit, err := renderPackTemplate(cfg)
		if err != nil {
			return nil, err
		}
		out[filepath.Join(RenderSystemdDir, PackUnitPrefix+"@.service")] = RenderedFile{Data: unit, Mode: 0o644}
		for name, render := range map[string]func(RenderConfig) ([]byte, error){
			ReportUnitPrefix + "@.service": renderReportTemplate, RetireUnitName: renderRetireUnit,
		} {
			data, err := render(cfg)
			if err != nil {
				return nil, err
			}
			out[filepath.Join(RenderSystemdDir, name)] = RenderedFile{Data: data, Mode: 0o644}
		}
	}
	out[RenderPolkitRule] = RenderedFile{Data: renderPolkit(cfg.ControllerUser, slugs, cfg.Pack != nil), Mode: 0o644}
	return out, nil
}

func (cfg *RenderConfig) check() error {
	switch {
	case !userRe.MatchString(cfg.ControllerUser) || cfg.ControllerUser == "root":
		return fmt.Errorf("agent-units: controller user %q is not a user name (and never root)", cfg.ControllerUser)
	case len(cfg.Body) == 0 || !filepath.IsAbs(cfg.Body[0]):
		return errors.New("agent-units: the body must start with an absolute program")
	case !gatewayRe.MatchString(cfg.GatewayURL):
		return errors.New("agent-units: the gateway URL must be http(s)://host[:port]")
	case len(cfg.GatewayAddrs) == 0:
		return errors.New("agent-units: the gateway has no address: IPAddressAllow= is rendered from addresses, and a name that does not resolve fails the render")
	case !memoryRe.MatchString(cfg.MemoryMax) || !quotaRe.MatchString(cfg.CPUQuota) || cfg.TasksMax < 1 || cfg.TasksMax > 1<<20:
		return errors.New("agent-units: memory_max, tasks_max and cpu_quota must be set (e.g. 2G, 256, 200%)")
	case cfg.RuntimeMax < time.Second:
		return errors.New("agent-units: the RuntimeMaxSec= backstop must be at least a second")
	}
	for _, p := range []string{cfg.InputRoot, cfg.OutputRoot, cfg.ConfigRoot, cfg.CredStore} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, " %$\"\\\n") {
			return fmt.Errorf("agent-units: path %q must be absolute, clean and plain", p)
		}
	}
	for _, a := range cfg.Body {
		if strings.ContainsAny(a, "\x00\n\r") {
			return errors.New("agent-units: a body argument holds a NUL or a line break")
		}
	}
	return nil
}

// renderGrants is the profile's grants file: both lanes' servers (a name granted differently in
// the two lanes is refused), each with a locality. The catalog records none, so every server is
// non-local and never receives the trace (decision 3: a server is local only when the registry
// says so, which the render cannot yet read). With it come the declared addresses of the
// profile's network servers, sorted, for the template's IPAddressAllow= (decision 7): a network
// server with none is refused.
func renderGrants(p UnitProfile) ([]byte, []netip.Addr, error) {
	servers := map[string]grantServer{}
	var addrs []netip.Addr
	for _, lane := range []map[string]runner.Server{p.Real, p.Shadow} {
		for id, sv := range lane {
			if !slugRe.MatchString(id) || len(id) > 64 {
				return nil, nil, fmt.Errorf("agent-units: profile %s: server id %q is not a slug", p.Slug, id)
			}
			kind := sv.Kind
			if kind == "" {
				kind = id
			}
			var g grantServer
			if sv.URL != "" {
				ng, declared, err := networkGrant(kind, sv)
				if err != nil {
					return nil, nil, fmt.Errorf("agent-units: profile %s: server %s: %v", p.Slug, id, err)
				}
				g = ng
				addrs = append(addrs, declared...)
			} else {
				if !commandRe.MatchString(sv.Command) || len(sv.Command) > 512 || len(sv.Args) > 64 {
					return nil, nil, fmt.Errorf("agent-units: profile %s: server %s: the command is not an absolute path", p.Slug, id)
				}
				for k := range sv.Env {
					// the MCP catalog's DENIED_ENV, as the grants schema refuses it; a credential
					// never rides here (the file is readable by the profile's group)
					if !envNameRe.MatchString(k) || grants.DeniedEnv(k) {
						return nil, nil, fmt.Errorf("agent-units: profile %s: server %s: env %s is refused", p.Slug, id, k)
					}
				}
				g = grantServer{Kind: kind, Transport: "stdio", Locality: "non-local", Command: sv.Command, Args: sv.Args, Env: sv.Env}
			}
			if prev, ok := servers[id]; ok {
				a, _ := json.Marshal(prev)
				b, _ := json.Marshal(g)
				if string(a) != string(b) {
					return nil, nil, fmt.Errorf("agent-units: profile %s: server %s is granted differently in the real and shadow lanes; the grants file holds one server per id", p.Slug, id)
				}
			}
			servers[id] = g
		}
	}
	body, err := json.Marshal(servers)
	if err != nil {
		return nil, nil, err
	}
	digest := sha256.Sum256(append([]byte(p.Revision+"\n"), body...))
	g := grantsFile{GrantsVersion: GrantsVersion, Profile: p.Slug, ProfileDigest: "sha256:" + hex.EncodeToString(digest[:]), Servers: servers}
	data, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	return append(data, '\n'), slices.Compact(addrs), nil
}

// execQuote is one ExecStart= argument: double-quoted, with \, " and the specifier and variable
// characters escaped, so the service manager runs exactly this argv.
func execQuote(a string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$")
	return `"` + r.Replace(a) + `"`
}

// envQuote is one Environment= assignment, quoted.
func envQuote(k, v string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%")
	return `"` + k + "=" + r.Replace(v) + `"`
}

// renderTemplate is hnx-agent-<slug>@.service (ADR-0051 decisions 7 and 8). Every path uses %i,
// the escaped instance name (a run id: 32 lower-case hex digits), never %I. serverAddrs are the
// declared addresses of the profile's granted network servers: with the gateway's and the
// resolvers' they are everything a run may reach, each one plain address (IPAddressDeny=any
// refuses the rest; no prefix, no name).
func renderTemplate(cfg RenderConfig, slug, grantsPin string, serverAddrs []netip.Addr) ([]byte, error) {
	user := UserOf(slug)
	outRoot := filepath.Join(cfg.OutputRoot, slug)
	runDir := outRoot + "/%i"
	in := cfg.InputRoot + "/%i/in/"
	argv := make([]string, len(cfg.Body))
	for i, a := range cfg.Body {
		argv[i] = execQuote(a)
	}
	var allow []string
	for _, a := range slices.Concat(cfg.GatewayAddrs, cfg.ResolverAddrs, serverAddrs) {
		if !a.IsValid() || a.Zone() != "" || a.IsUnspecified() {
			return nil, errors.New("agent-units: an address is not one plain address")
		}
		allow = append(allow, a.Unmap().String())
	}
	slices.Sort(allow)
	allow = slices.Compact(allow)
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# Rendered by `controller agent-units` (hnx gen agent-units); never edit: re-render.")
	w("# One session of agent profile %s per instance; the instance name is the run id (ADR-0051", slug)
	w("# decision 7). The controller may only start and stop instances (the polkit rule).")
	w("[Unit]")
	w("Description=Agent session %%i (profile %s)", slug)
	w("CollectMode=inactive-or-failed")
	w("")
	w("[Service]")
	w("Type=exec")
	w("User=%s", user)
	w("Group=%s", user)
	w("ExecStart=%s", strings.Join(argv, " "))
	w("WorkingDirectory=%s", runDir)
	w("UMask=0007")
	w("Environment=%s %s", envQuote("PATH", "/usr/local/bin:/usr/bin:/bin"), envQuote("LANG", "C.UTF-8"))
	w("Environment=%s", envQuote("HNX_GATEWAY_URL", cfg.GatewayURL))
	w("Environment=%s %s", envQuote("HNX_GRANTS_FILE", filepath.Join(cfg.ConfigRoot, slug, "grants.json")), envQuote("HNX_GRANTS_SHA256", grantsPin))
	w("Environment=\"HNX_RUN_DIR=%s\"", runDir)
	w("# the profile's gateway key, sealed to this host; plaintext only in this run's credentials")
	w("LoadCredentialEncrypted=%s:%s", runner.CredentialGatewayKey, filepath.Join(cfg.CredStore, user+"."+runner.CredentialGatewayKey))
	if cfg.ActivityToken {
		w("# the token the body reports the run's live state to the status hub with (optional there)")
		w("LoadCredentialEncrypted=%s:%s", CredentialActivityToken, filepath.Join(cfg.CredStore, user+"."+CredentialActivityToken))
	}
	w("# the run's inputs: the controller's 0600 files, copied by the service manager")
	for _, n := range inputNames(cfg.PackInput) {
		w("LoadCredential=%s:%s%s", n, in, n)
	}
	w("# sibling runs share the uid: each sees only its own run directory and credentials")
	w("TemporaryFileSystem=%s:ro /run/credentials:ro", cfg.OutputRoot)
	w("BindPaths=%s", runDir)
	w("PrivateTmp=yes")
	w("PrivatePIDs=yes")
	w("ProtectProc=invisible")
	w("ProtectSystem=strict")
	w("ProtectHome=yes")
	w("PrivateDevices=yes")
	w("ProtectKernelTunables=yes")
	w("ProtectKernelModules=yes")
	w("ProtectKernelLogs=yes")
	w("ProtectControlGroups=yes")
	w("ProtectClock=yes")
	w("ProtectHostname=yes")
	w("NoNewPrivileges=yes")
	w("CapabilityBoundingSet=")
	w("AmbientCapabilities=")
	w("RestrictSUIDSGID=yes")
	w("RestrictRealtime=yes")
	w("RestrictNamespaces=yes")
	w("LockPersonality=yes")
	w("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6")
	w("SystemCallArchitectures=native")
	w("SystemCallFilter=@system-service")
	w("SystemCallFilter=~@privileged @resources @mount")
	w("# a filtered call fails with EPERM instead of killing the run with SIGSYS (systemd's default): a runtime")
	w("# calls chown(2) on files it owns and ignores the refusal, as it does under any unprivileged user, and a")
	w("# session killed on its first one never starts (LL-702); the call is still refused, so no property is weaker")
	w("SystemCallErrorNumber=EPERM")
	w("# the gateway, the resolvers the deploy names and each granted network server's declared")
	w("# addresses; nothing else, and nothing resolved when a run starts")
	w("IPAddressDeny=any")
	w("IPAddressAllow=%s", strings.Join(allow, " "))
	w("MemoryMax=%s", cfg.MemoryMax)
	w("MemorySwapMax=0")
	w("TasksMax=%d", cfg.TasksMax)
	w("CPUQuota=%s", cfg.CPUQuota)
	w("RuntimeMaxSec=%d", int(cfg.RuntimeMax.Round(time.Second).Seconds()))
	w("KillMode=control-group")
	w("TimeoutStopSec=10")
	w("Restart=no")
	return []byte(b.String()), nil
}

// renderPolkit is the one rule that lets the controller act on run units (ADR-0051 decision 7):
// YES only for its own user, the start or stop verb, and a unit that is an instance of a rendered
// profile's template named by a run id; everything else falls through to the default deny.
//
// It is narrower than the ADR's pattern in two ways, both because StartTransientUnit asks polkit
// the same question as StartUnit (action manage-units, verb start, the unit's name): it names the
// rendered profiles' slugs, not any slug, so a transient unit could only take the name of an
// instance of an installed template, which the service manager refuses (the template is its
// fragment); and it refuses a request whose polkit.message is the transient-unit one.
func renderPolkit(user string, slugs []string, pack bool) []byte {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("// Rendered by `controller agent-units` (hnx gen agent-units); never edit: re-render.")
	w("// The controller (%s) may start and stop agent run units, and nothing else (ADR-0051", user)
	w("// decision 7): no transient unit, no restart, reload, kill or property change, nothing for an")
	w("// agent's uid. Anything not matched falls through to the default deny.")
	w("polkit.addRule(function(action, subject) {")
	w("    if (action.id != \"org.freedesktop.systemd1.manage-units\" || subject.user != %q) {", user)
	w("        return polkit.Result.NOT_HANDLED;")
	w("    }")
	w("    var verb = action.lookup(\"verb\");")
	w("    var unit = action.lookup(\"unit\");")
	w("    var message = action.lookup(\"polkit.message\") || \"\";")
	w("    if (message.indexOf(\"transient\") >= 0) {")
	w("        return polkit.Result.NOT_HANDLED;")
	w("    }")
	runs := fmt.Sprintf("/^hnx-agent-(?:%s)@[0-9a-f]{32}\\.service$/.test(unit)", strings.Join(slugs, "|"))
	if pack {
		runs = "(" + runs + " ||\n         /^(?:" + PackUnitPrefix + "|" + ReportUnitPrefix + ")@[0-9a-f]{32}\\.service$/.test(unit) ||\n         unit == \"" + RetireUnitName + "\")"
	}
	w("    if ((verb == \"start\" || verb == \"stop\") &&")
	w("        %s) {", runs)
	w("        return polkit.Result.YES;")
	w("    }")
	w("    return polkit.Result.NOT_HANDLED;")
	w("});")
	return []byte(b.String())
}
