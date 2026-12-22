// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"net/http"
	"strconv"
)

// HeaderAttemptedFallbacks says how many fallback roles were tried when one of them served.
const HeaderAttemptedFallbacks = "X-HNX-Attempted-Fallbacks"

// statusClientGone is recorded when the caller hung up before any deployment answered.
const statusClientGone = 499

// route tries the role's deployments in order, then each fallback role that TLP and its own
// limit admit (a refused fallback is skipped), and answers 502 when every one failed with a
// fallback-eligible error or was skipped (ADR-0038 d4 and d5).
func (s *Server) route(w http.ResponseWriter, r *http.Request, cl *call) {
	credsRefused := false
	if s.tryRole(w, r, cl, cl.role, &credsRefused) {
		return
	}
	for _, name := range cl.role.Fallbacks {
		if r.Context().Err() != nil {
			break
		}
		fr := s.cfg.Roles[name]
		if !s.tlpAdmit(cl, fr).Allowed {
			s.log.Info("fallback skipped: tlp", "request_id", cl.id, "role", name)
			continue
		}
		if !s.limits.AdmitRole(cl.res, name, s.estimate(cl, fr)) {
			s.log.Info("fallback skipped: role limit", "request_id", cl.id, "role", name)
			continue
		}
		cl.fallbacks++
		if s.tryRole(w, r, cl, fr, &credsRefused) {
			return
		}
	}
	if r.Context().Err() != nil {
		cl.status = statusClientGone
		return
	}
	e := upstreamExhausted(credsRefused)
	if !cl.called && cl.unsupported != nil {
		// no deployment could take the request: that is the caller's error, not the upstream's
		e = cl.unsupported
	}
	cl.status, cl.errorCode, cl.upstreamEr = e.status, e.code, cl.streamEr
	e.write(w)
}

// markServed sets HeaderAttemptedFallbacks on a success answered by a fallback role; called just
// before a 2xx reply is written (an error answered on a fallback's behalf carries none).
func (cl *call) markServed(w http.ResponseWriter) {
	if cl.fallbacks > 0 {
		w.Header().Set(HeaderAttemptedFallbacks, strconv.Itoa(cl.fallbacks))
	}
}

// tryRole tries the role's tiers lowest first, and within a tier its deployments balanced (tier.go); true once one answered the caller.
// A resting deployment (stream.go) is tried after every other one of the role, so it takes no
// traffic while another can answer and is still asked before a fallback role.
// credsRefused is set when an upstream answered 401 or 403 (ADR-0038 d4).
func (s *Server) tryRole(w http.ResponseWriter, r *http.Request, cl *call, role *Role, credsRefused *bool) bool {
	now := s.now()
	var resting []*Deployment
	try := func(d *Deployment) (stop bool) {
		return s.tryDeployment(w, r, cl, role, d, credsRefused) || r.Context().Err() != nil
	}
	answered := func() bool { return cl.servedRole != "" }
	for _, t := range role.tierList() {
		for _, d := range t.order() {
			if d.resting(now) {
				resting = append(resting, d)
			} else if try(d) {
				return answered()
			}
		}
	}
	for _, d := range resting {
		if try(d) {
			return answered()
		}
	}
	return false
}

// tryDeployment makes one attempt on d, counted in flight for the tier's balancing; true when it
// answered the caller.
func (s *Server) tryDeployment(w http.ResponseWriter, r *http.Request, cl *call, role *Role, d *Deployment, credsRefused *bool) bool {
	if r.Context().Err() != nil {
		return false
	}
	d.inflight.Add(1)
	res := s.attempt(w, r, cl, d)
	d.inflight.Add(-1)
	s.counters.attempt(role.alias, d.ID, res.answered)
	s.streamOutcome(cl, role, d, res)
	if res.emptyStream {
		cl.streamEr = clip("deployment "+d.ID+": "+res.reason, 2*maxExcerptBytes)
	}
	if res.upstreamOK && (!res.answered || res.code == errOverloaded.code) {
		// the reply was discarded: charge the attempt what it reserved (settled in record)
		tokens := s.estimate(cl, role)
		if res.hungUp {
			tokens = res.usage.total()
		}
		cl.discarded = append(cl.discarded, spent{role: role.alias, tokens: tokens})
	}
	if res.answered {
		cl.status, cl.errorCode, cl.servedRole, cl.deployment = res.status, res.code, role.alias, d.ID
		cl.usage, cl.ttft, cl.upstreamEr = res.usage, res.ttft, res.upstreamErr
		if res.broken != "" {
			// the caller got a 200 and then an error event: the record says the call failed
			cl.status, cl.errorCode = http.StatusBadGateway, codeStreamBroken
			cl.upstreamEr = clip("deployment "+d.ID+": "+res.broken, 2*maxExcerptBytes)
		}
		return true
	}
	if res.unsupported != nil && cl.unsupported == nil {
		cl.unsupported = res.unsupported
	}
	if res.credsRefused {
		*credsRefused = true
	}
	s.log.Warn("deployment failed, trying the next", "request_id", cl.id,
		"deployment", d.ID, "reason", res.reason)
	return false
}
