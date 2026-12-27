// SPDX-License-Identifier: Apache-2.0

package gateway

// The gateway's part of the fleet stop (ADR-0047 decision 11): the switches are
// internal/fleetstop's; this file says whom a stop refuses and serves the stop routes.

import (
	"net/http"
	"strings"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fleetstop"
)

// The fleet routes; they exist only on a gateway that has the switches.
const (
	routeFleetStatus = "GET /admin/fleet"
	routeFleetStop   = "POST /admin/fleet/stop"
	routeFleetStart  = "POST /admin/fleet/start"
)

var errFleetStopped = &apiError{status: http.StatusForbidden, typ: "permission_error", code: "fleet_stopped",
	message: "the fleet is stopped: this key is not served until the operator starts it"}

// fleetBody is what the gateway reports of its stop, the controller's members and the scope.
type fleetBody struct {
	fleetstop.State
	Scope string `json:"scope,omitempty"`
}

func (s *Server) fleetState() fleetBody {
	st, scope := s.fleet.State()
	return fleetBody{st, scope}
}

// carriesAgents says whether the key carries agent traffic: a profile owns it, the config marks it
// (agent), or it is bound to run tokens (optional: a backend-level key; required: a run's own calls).
func carriesAgents(k *Key) bool {
	return strings.HasPrefix(k.Owner, "profile:") || k.Agent || k.binding() != bindingNone
}

// fleetAdmits says whether c may be served now. The admin and telemetry keys always are, so the
// operator can see what happened.
func (s *Server) fleetAdmits(c *caller) bool {
	return s.fleet == nil || c.kind != callerKey || s.fleet.Admit(carriesAgents(c.key), func() {})
}

// fleetRefused writes and logs the refusal of a caller the stop holds; false: serve it. The log
// is one line a second for a key, as for a refused run token: the body is not read.
func (s *Server) fleetRefused(w http.ResponseWriter, c *caller) bool {
	if s.fleetAdmits(c) {
		return false
	}
	s.logFleetRefusals(s.fleetRefusals.count(s.now(), refusalKind{c.alias(), errFleetStopped.code}))
	errFleetStopped.write(w)
	return true
}

func (s *Server) logFleetRefusals(lines []refusalLine) {
	for _, l := range lines {
		s.log.Warn("calls refused: the fleet is stopped", "key", l.key, "refused", l.n)
	}
}

// serveFleet serves the stop routes: status and stop to the stop key and the admin key, start to
// the admin key only.
func (s *Server) serveFleet(w http.ResponseWriter, r *http.Request, route string) {
	stopKey, c := s.secrets.isStopKey(r), s.secrets.authenticate(r)
	admin := c != nil && c.kind == callerAdmin
	by := AdminAlias
	if stopKey {
		by = "@stop"
	}
	switch {
	case !stopKey && c == nil:
		s.refuseKey(w, r)
		return
	case !admin && (!stopKey || route == routeFleetStart):
		errRoute.write(w)
		return
	}
	switch route {
	case routeFleetStop:
		scope := fleetstop.ScopeAgents
		if q := r.URL.Query(); q.Has("scope") {
			switch q.Get("scope") { // the scope is one of ours from here, never the request's text
			case fleetstop.ScopeAgents:
			case fleetstop.ScopeAll:
				scope = fleetstop.ScopeAll
			default:
				badRequest("invalid_request", "scope is agents or all").write(w)
				return
			}
		}
		if err := s.fleet.Stop(scope); err != nil {
			s.log.Error("fleet stop not stored", "by", by, "scope", scope, "err", err)
			(&apiError{status: 500, typ: "server_error", code: "fleet_stop_not_stored",
				message: "stopped, but the stop could not be stored and a restart would lose it: create the stop file on the host"}).write(w)
			return
		}
		s.log.Warn("fleet stopped", "by", by, "scope", scope)
	case routeFleetStart:
		if err := s.fleet.Start(); err != nil {
			s.log.Error("fleet stop flag not cleared", "err", err)
			(&apiError{status: 500, typ: "server_error", code: "fleet_start_failed",
				message: "the stop flag could not be cleared: the fleet stays stopped (see the gateway's log)"}).write(w)
			return
		}
		s.log.Warn("fleet started", "by", by)
	}
	writeJSON(w, http.StatusOK, s.fleetState())
}
