// SPDX-License-Identifier: Apache-2.0

package perprofile

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// recorder is a runner that keeps the sessions it was given and answers with its name.
type recorder struct {
	name  string
	got   []runner.Session
	swept int
	left  []error
}

func (r *recorder) Run(_ context.Context, s runner.Session) (*runner.Result, error) {
	r.got = append(r.got, s)
	return &runner.Result{Response: r.name}, nil
}

func (r *recorder) Sweep(context.Context) []error {
	r.swept++
	return r.left
}

// plain is a runner with no Sweep.
type plain struct{}

func (plain) Run(context.Context, runner.Session) (*runner.Result, error) {
	return &runner.Result{}, nil
}

func selection(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func pair(t *testing.T, of map[string]string) (*Runner, *recorder, *recorder) {
	t.Helper()
	ex, ag := &recorder{name: "exec"}, &recorder{name: "agent"}
	r, err := New(Config{
		Exec: ex, Agent: ag, Of: selection(of),
		ModelRoles: map[string]string{"engine-a": "main-reasoner"}, CloudRole: "cloud-reasoner",
	})
	if err != nil {
		t.Fatal(err)
	}
	return r, ex, ag
}

// Each session goes to its profile's runner and to no other; the exec runner's session is the
// pool's, untouched, and the agent runner's has the backend's model role for a home.
func TestRun_EachProfileRunsOnItsOwnRunner(t *testing.T) {
	r, ex, ag := pair(t, map[string]string{"collect": Exec, "triage": Agent})
	local := runner.Target{Backend: "engine-a", Home: "/etc/homes/engine-a", Endpoint: "engine-a"}
	for key, want := range map[string]string{"collect": "exec", "triage": "agent"} {
		res, err := r.Run(context.Background(), runner.Session{RunID: "r-" + key, AgentKey: key, Target: local})
		if err != nil || res.Response != want {
			t.Fatalf("%s: ran on %q (%v), want %s", key, res.Response, err, want)
		}
	}
	if len(ex.got) != 1 || len(ag.got) != 1 {
		t.Fatalf("exec ran %d sessions and agent %d, want one each", len(ex.got), len(ag.got))
	}
	if got := ex.got[0].Target; got.Home != local.Home || got.Backend != local.Backend || got.Endpoint != local.Endpoint {
		t.Fatalf("the exec runner's session was changed: %+v", got)
	}
	if got := ag.got[0].Target; got.Home != "main-reasoner" || got.Backend != "engine-a" || got.Endpoint != local.Endpoint {
		t.Fatalf("the agent runner's target: %+v, want the backend's model role for a home", got)
	}
	// the cloud leg has no backend name: its role is the cloud backend's
	if _, err := r.Run(context.Background(), runner.Session{AgentKey: "triage", Target: runner.Target{Cloud: true, Home: "/etc/homes/cloud"}}); err != nil {
		t.Fatal(err)
	}
	if got := ag.got[1].Target; got.Home != "cloud-reasoner" || !got.Cloud {
		t.Fatalf("the agent runner's cloud target: %+v", got)
	}
}

// A profile with no runner, and an agent session on a backend with no model role, are refused
// before either runner starts anything, with no class: the pool does not move them elsewhere.
func TestRun_RefusalsCarryNoClass(t *testing.T) {
	r, ex, ag := pair(t, map[string]string{"triage": Agent, "odd": "harness"})
	for name, s := range map[string]runner.Session{
		"no runner":      {AgentKey: "stranger", Target: runner.Target{Backend: "engine-a"}},
		"no model role":  {AgentKey: "triage", Target: runner.Target{Backend: "engine-b"}},
		"unknown runner": {AgentKey: "odd", Target: runner.Target{Backend: "engine-a"}},
	} {
		res, err := r.Run(context.Background(), s)
		if err == nil || res == nil || runner.ClassOf(err) != runner.Internal {
			t.Errorf("%s: res %v, err %v (class %v), want a refusal with no class", name, res, err, runner.ClassOf(err))
		}
	}
	if len(ex.got)+len(ag.got) != 0 {
		t.Fatalf("a refused session reached a runner: exec %d, agent %d", len(ex.got), len(ag.got))
	}
	r2, err := New(Config{Exec: plain{}, Agent: plain{}, Of: selection(map[string]string{"triage": Agent})})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r2.Run(context.Background(), runner.Session{AgentKey: "triage", Target: runner.Target{Cloud: true}}); err == nil || !strings.Contains(err.Error(), "the cloud backend has no model role") {
		t.Fatalf("a cloud leg with no cloud role: %v", err)
	}
}

// Sweep reaches every runner that keeps runs, and reports what each could not clear.
func TestSweep_ReachesEachRunnerThatSweeps(t *testing.T) {
	left := errors.New("run 00aa could not be cleared")
	ag := &recorder{name: "agent", left: []error{left}}
	r, err := New(Config{Exec: plain{}, Agent: ag, Of: selection(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Sweep(context.Background()); len(got) != 1 || !errors.Is(got[0], left) || ag.swept != 1 {
		t.Fatalf("Sweep = %v after %d sweeps", got, ag.swept)
	}
}

func TestNew_Refusals(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no exec runner":  {Agent: plain{}, Of: selection(nil)},
		"no agent runner": {Exec: plain{}, Of: selection(nil)},
		"no selection":    {Exec: plain{}, Agent: plain{}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
