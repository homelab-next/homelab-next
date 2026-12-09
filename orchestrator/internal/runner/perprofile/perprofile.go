// SPDX-License-Identifier: Apache-2.0

// Package perprofile is the controller's runner under runner.kind profile (ADR-0051 decision 18):
// one runner.Runner for the pool, which hands each session to the runner its profile is
// configured for. The pool, the queue and the admission count stay one: they see a single Runner
// and never learn which of the two ran a session.
//
// It chooses, and nothing else. A session runs on the exec runner exactly as under kind exec. A
// session on the agent runner differs from kind agent in one field: its Target.Home, which under
// kind profile stays the exec runner's reference, is replaced by the backend's model role. A
// session whose profile has no runner, or whose backend has no model role, is refused with no
// class (Internal): it is the configuration's fault, never a backend's, so the pool neither
// retries it elsewhere nor starts a cloud leg for it.
package perprofile

import (
	"context"
	"errors"
	"fmt"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// The runners a profile may be given.
const (
	Exec  = "exec"
	Agent = "agent"
)

// Config is the two runners and the selection between them.
type Config struct {
	// Exec and Agent are the configured runners; both are required.
	Exec, Agent runner.Runner
	// Of is the runner (Exec or Agent) of the profile agentKey, and whether it has one.
	Of func(agentKey string) (string, bool)
	// ModelRoles is, per backend name, the model role an agent session on it asks the gateway
	// for; CloudRole the cloud leg's ("" when there is no cloud leg).
	ModelRoles map[string]string
	CloudRole  string
}

// Runner hands each session to its profile's runner.
type Runner struct{ cfg Config }

// New checks cfg and returns its runner.
func New(cfg Config) (*Runner, error) {
	if cfg.Exec == nil || cfg.Agent == nil {
		return nil, errors.New("perprofile: both the exec runner and the agent runner are required")
	}
	if cfg.Of == nil {
		return nil, errors.New("perprofile: the selection is required")
	}
	return &Runner{cfg: cfg}, nil
}

// Run implements runner.Runner. It never returns a nil *Result.
func (r *Runner) Run(ctx context.Context, s runner.Session) (*runner.Result, error) {
	kind, ok := r.cfg.Of(s.AgentKey)
	if !ok {
		return &runner.Result{}, fmt.Errorf("profile %s has no runner: runner.profiles names it under neither exec nor agent and sets no default", s.AgentKey)
	}
	switch kind {
	case Exec:
		return r.cfg.Exec.Run(ctx, s)
	case Agent:
		role := r.cfg.CloudRole
		if !s.Target.Cloud {
			role = r.cfg.ModelRoles[s.Target.Backend]
		}
		if role == "" {
			where := "the cloud backend"
			if !s.Target.Cloud {
				where = "backend " + s.Target.Backend
			}
			return &runner.Result{}, fmt.Errorf("profile %s runs on the agent runner and %s has no model role (runner.agent.model_roles)", s.AgentKey, where)
		}
		s.Target.Home = role
		return r.cfg.Agent.Run(ctx, s)
	}
	return &runner.Result{}, fmt.Errorf("profile %s: runner %q is not one of exec and agent", s.AgentKey, kind)
}

// sweeper is the optional capability of a runner that clears what a crashed controller left.
type sweeper interface {
	Sweep(context.Context) []error
}

// Sweep clears the runs a previous controller left, on each runner that keeps any (the agent
// runner's unit launcher).
func (r *Runner) Sweep(ctx context.Context) []error {
	var out []error
	for _, rr := range []runner.Runner{r.cfg.Exec, r.cfg.Agent} {
		if sw, ok := rr.(sweeper); ok {
			out = append(out, sw.Sweep(ctx)...)
		}
	}
	return out
}
