// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runpack"
)

func packUnit() *PackUnit {
	return &PackUnit{User: "hnx-memory", RecordsDir: "/var/lib/hnx/run-records", Limit: 20 * time.Second,
		Command: []string{"/opt/hnx/bin/hnx", "agent", "run", "pack", "--state", "/var/lib/hnx/memory/state.json", "--profile", "100%$x"}}
}

// The polkit rule lets the controller start and stop the pack's template for a run id, and
// nothing else: the rule itself is evaluated, then each mutant of it must be told apart.
func TestRunPack_ThePolkitRuleAllowsStartAndStopOfAPackForARunIDAndNothingElse(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node to evaluate the rule with")
	}
	const id = "0123456789abcdef0123456789abcdef"
	type ask struct {
		User, Verb, Unit, Message, Action string
		Allowed                           bool `json:"-"`
	}
	manage := "org.freedesktop.systemd1.manage-units"
	a := func(verb, unit string, allowed bool) ask {
		return ask{User: "orchestrator", Verb: verb, Unit: unit, Action: manage, Allowed: allowed}
	}
	asks := []ask{
		a("start", "hnx-run-pack@"+id+".service", true),
		a("stop", "hnx-run-pack@"+id+".service", true),
		a("start", "hnx-agent-triage@"+id+".service", true),
		a("restart", "hnx-run-pack@"+id+".service", false),
		a("reload", "hnx-run-pack@"+id+".service", false),
		a("start", "hnx-run-pack@.service", false),
		a("start", "hnx-run-pack@"+"latest.service", false),
		a("start", "hnx-run-pack@"+id+"0.service", false),
		a("start", "hnx-run-pack@"+strings.ToUpper(id)+".service", false),
		a("start", "hnx-run-pack@"+id+".service.d", false),
		a("start", "x-hnx-run-pack@"+id+".service", false),
		a("start", "hnx-run-packs@"+id+".service", false),
		a("start", "hnx-run-pack@"+id+".timer", false),
		a("start", "sshd.service", false),
		{User: "hnx-memory", Verb: "start", Unit: "hnx-run-pack@" + id + ".service", Action: manage},
		{User: "orchestrator", Verb: "start", Unit: "hnx-run-pack@" + id + ".service", Action: "org.freedesktop.systemd1.manage-unit-files"},
		{User: "orchestrator", Verb: "start", Unit: "hnx-run-pack@" + id + ".service", Action: manage, Message: "Start transient unit"},
	}
	// allowed evaluates rule for every ask with a polkit of the few names it uses
	allowed := func(rule string) []bool {
		t.Helper()
		in, err := json.Marshal(asks)
		if err != nil {
			t.Fatal(err)
		}
		js := `var rule; var polkit = {Result: {YES: "yes", NOT_HANDLED: "no"}, addRule: function (f) { rule = f; }};
` + rule + `
console.log(JSON.stringify(` + string(in) + `.map(function (q) {
  return rule({id: q.Action, lookup: function (k) { return {verb: q.Verb, unit: q.Unit, "polkit.message": q.Message}[k]; }}, {user: q.User}) === "yes";
})));`
		path := filepath.Join(t.TempDir(), "rule.js")
		if err := os.WriteFile(path, []byte(js), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(node, path).CombinedOutput()
		var got []bool
		if err == nil {
			err = json.Unmarshal(out, &got)
		}
		if err != nil {
			t.Fatalf("node: %v\n%s", err, out)
		}
		return got
	}
	wrong := func(rule string) (bad []ask) {
		for i, got := range allowed(rule) {
			if got != asks[i].Allowed {
				bad = append(bad, asks[i])
			}
		}
		return bad
	}
	rule := string(renderPolkit("orchestrator", []string{"triage"}, true))
	if bad := wrong(rule); len(bad) != 0 {
		t.Fatalf("the rule answers these wrongly: %+v\n%s", bad, rule)
	}
	const pack = `/^hnx-run-pack@[0-9a-f]{32}\.service$/`
	for name, mutant := range map[string][2]string{
		"any verb":          {`(verb == "start" || verb == "stop") &&`, ``},
		"any instance name": {pack, `/^hnx-run-pack@.*\.service$/`},
		"unanchored":        {pack, `/hnx-run-pack@[0-9a-f]{32}\.service/`},
		"any unit":          {pack + `.test(unit)`, `true`},
		"any user":          {`subject.user != "orchestrator"`, `false`},
		"transient too":     {`indexOf("transient") >= 0`, `indexOf("no such word") >= 0`},
	} {
		changed := strings.Replace(rule, mutant[0], mutant[1], 1)
		if changed == rule {
			t.Fatalf("mutant %s changes nothing", name)
		}
		if len(wrong(changed)) == 0 {
			t.Errorf("mutant %s is not told apart", name)
		}
	}
}

// The pack's template: a run unit's hardening, the memory user, no network, no credential but the
// request, and only the records (and the state's lock) writable.
func TestRunPack_TheRenderedUnit(t *testing.T) {
	cfg := renderCfg()
	cfg.Pack = packUnit()
	out, err := RenderUnits(cfg, []UnitProfile{{Slug: "triage", Revision: "0123456789ab"}})
	if err != nil {
		t.Fatal(err)
	}
	unit := string(out["etc/systemd/system/hnx-run-pack@.service"].Data)
	lines := strings.Split(unit, "\n")
	for _, want := range []string{
		"Type=oneshot", "User=hnx-memory", "IPAddressDeny=any",
		"RestrictAddressFamilies=AF_UNIX", "NoNewPrivileges=yes", "ProtectSystem=strict", "CapabilityBoundingSet=",
		"SystemCallFilter=~@privileged @resources @mount", "TimeoutStartSec=20", "SuccessExitStatus=3",
		"LoadCredential=request:/var/lib/orchestrator/runs/pack/%i",
		"ReadWritePaths=/var/lib/hnx/run-records", "ReadWritePaths=-/var/lib/hnx/memory",
		`ExecStart="/opt/hnx/bin/hnx" "agent" "run" "pack" "--state" "/var/lib/hnx/memory/state.json" "--profile" "100%%$$x" "--records" "/var/lib/hnx/run-records" "%d/request"`,
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("the pack unit lacks %q:\n%s", want, unit)
		}
	}
	if strings.Count(unit, "LoadCredential") != 1 || strings.Contains(unit, "IPAddressAllow") || strings.Contains(unit, "Group=") ||
		strings.Contains(unit, "@chown") {
		t.Errorf("the pack unit has more than the request and no network:\n%s", unit)
	}
	for name, mut := range map[string]func(*PackUnit){
		"root":                  func(p *PackUnit) { p.User = "root" },
		"the controller's user": func(p *PackUnit) { p.User = "orchestrator" },
		"an agent's user":       func(p *PackUnit) { p.User = "hnx-agent-triage" },
		"a line break":          func(p *PackUnit) { p.Command = append(p.Command, "a\nUser=root") },
		"no command":            func(p *PackUnit) { p.Command = nil },
	} {
		cfg.Pack = packUnit()
		mut(cfg.Pack)
		if _, err := RenderUnits(cfg, []UnitProfile{{Slug: "triage", Revision: "0123456789ab"}}); err == nil {
			t.Errorf("%s was rendered", name)
		}
	}
}

// endingUnits answers a start with one end, or none at all. busy starts are refused as while a
// stop is under way.
type endingUnits struct {
	fakeUnits
	answer *unitEnd
	busy   int
	calls  []string
}

func (f *endingUnits) Stop(ctx context.Context, unit string) error {
	f.mu.Lock()
	f.calls = append(f.calls, "stop")
	f.mu.Unlock()
	return f.fakeUnits.Stop(ctx, unit)
}

func (f *endingUnits) Start(_ context.Context, unit string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "start")
	f.started = append(f.started, unit)
	if f.busy > 0 {
		f.busy--
		return dbus.Error{Name: "org.freedesktop.systemd1.TransactionIsDestructive"}
	}
	if f.startErr == nil && f.answer != nil {
		f.watches[unit] <- *f.answer
	}
	return f.startErr
}

func (f *endingUnits) log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// The launcher starts the run's own instance, reports its exit status, calls a unit that did not
// end well a failure and stops one that outlives the limit.
func TestRunPack_TheUnitLauncherReportsHowTheUnitEnded(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	for name, c := range map[string]struct {
		end     *unitEnd
		start   error
		status  int
		timeout bool // runpack.ErrTimeout
		fails   bool
	}{
		"ready":           {end: &unitEnd{Result: "success", Code: cldExited}},
		"a failed result": {end: &unitEnd{Result: "success", Code: cldExited, Status: 3}, status: 3},
		"exit 1":          {end: &unitEnd{Result: "exit-code", Code: cldExited, Status: 1}, fails: true},
		"killed":          {end: &unitEnd{Result: "signal", Code: cldKilled, Status: 9}, fails: true},
		"its own limit":   {end: &unitEnd{Result: "timeout", Code: cldKilled, Status: 15}, fails: true, timeout: true},
		"not started":     {start: errors.New("denied"), fails: true},
		"never ends":      {fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := &endingUnits{fakeUnits: fakeUnits{watches: map[string]chan unitEnd{}, procs: nil, startErr: c.start}, answer: c.end}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			status, err := (&PackUnits{bus: f}).Launch(ctx, id, "")
			if (err != nil) != c.fails || status != c.status || errors.Is(err, runpack.ErrTimeout) != c.timeout {
				t.Fatalf("Launch = %d, %v", status, err)
			}
			if want := []string{"hnx-run-pack@" + id + ".service"}; !slices.Equal(f.started, want) {
				t.Errorf("started %v", f.started)
			}
			// a unit left from before is stopped, never joined
			if got := f.log(); len(got) < 2 || got[0] != "stop" || got[1] != "start" {
				t.Errorf("calls = %v", got)
			}
			if name != "never ends" {
				return
			}
			for deadline := time.After(2 * time.Second); len(f.log()) < 3; {
				select {
				case <-deadline:
					t.Fatal("the unit was not stopped")
				case <-time.After(5 * time.Millisecond):
				}
			}
		})
	}
}

// A start refused while the earlier unit's stop is under way is asked again.
func TestRunPack_AStartWaitsForTheEarlierStop(t *testing.T) {
	f := &endingUnits{fakeUnits: fakeUnits{watches: map[string]chan unitEnd{}}, answer: &unitEnd{Result: "success", Code: cldExited}, busy: 2}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	status, err := (&PackUnits{bus: f}).Launch(ctx, "0123456789abcdef0123456789abcdef", "")
	if want := []string{"stop", "start", "start", "start"}; err != nil || status != 0 || !slices.Equal(f.log(), want) {
		t.Fatalf("Launch = %d, %v; calls %v", status, err, f.log())
	}
}
