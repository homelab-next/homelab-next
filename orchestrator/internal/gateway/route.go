// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"net/http"
	"slices"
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
	if cl.stopped {
		s.stopCall(w, cl)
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
		if cl.stopped {
			s.stopCall(w, cl)
			return
		}
	}
	if r.Context().Err() != nil {
		cl.status = statusClientGone
		return
	}
	e := upstreamExhausted(credsRefused)
	if cl.wrongModel != "" && !cl.otherFailure {
		e = upstreamWrongModel(cl.alias)
	}
	if !cl.called && cl.unsupported != nil {
		// no deployment could take the request: that is the caller's error, not the upstream's
		e = cl.unsupported
	}
	if cl.hold != nil {
		if spent := cl.runs.refusalAfter(cl.hold); spent != nil {
			e = spent
		}
	}
	cl.status, cl.errorCode, cl.upstreamEr, cl.budgetHeld = e.status, e.code, cl.streamEr, e.held
	cl.unserved()
	e.write(w)
}

// stopCall answers a call the fleet stop caught between attempts or before its first. One that
// never reached a deployment spends nothing.
func (s *Server) stopCall(w http.ResponseWriter, cl *call) {
	if !cl.called && len(cl.discarded) == 0 {
		s.limits.Cancel(cl.res)
		cl.refused = true
	}
	cl.status, cl.errorCode = errFleetStopped.status, errFleetStopped.code
	cl.unserved()
	errFleetStopped.write(w)
}

// markServed sets HeaderAttemptedFallbacks on a success answered by a fallback role; called just
// before a 2xx reply is written (an error answered on a fallback's behalf carries none).
func (cl *call) markServed(w http.ResponseWriter) {
	if cl.fallbacks > 0 {
		w.Header().Set(HeaderAttemptedFallbacks, strconv.Itoa(cl.fallbacks))
	}
}

// tryRole tries the role's tiers lowest first, and within a tier its deployments balanced (tier.go); true once one answered the caller.
// The attempts go in this order, all before any fallback role:
//  1. the deployments the request fits and that are not resting (stream.go);
//  2. those it fits that are resting, so a resting one takes no traffic while another can answer;
//  3. those whose window looks too small (fit.go) but that it fits at the usage estimate's bytes a
//     token, the ones not resting first: the estimate that passed them over must not turn a request
//     they could serve into an error;
//  4. the rest, largest window first, and only while nothing of the role was sent the request, so
//     that the refusal the caller gets is that one's.
//
// credsRefused is set when an upstream answered 401 or 403 (ADR-0038 d4).
func (s *Server) tryRole(w http.ResponseWriter, r *http.Request, cl *call, role *Role, credsRefused *bool) bool {
	now := s.now()
	need := cl.contextNeed(fitBytesPerToken)
	floor := contextFloor(role, need)
	var resting, small []*Deployment
	// cl.called is narrowed to this role while it is tried
	before := cl.called
	cl.called = false
	defer func() { cl.called = cl.called || before }()
	try := func(d *Deployment) (stop bool) {
		return s.tryDeployment(w, r, cl, role, d, credsRefused) || r.Context().Err() != nil
	}
	answered := func() bool { return cl.servedRole != "" }
	for _, t := range role.tierList() {
		for _, d := range t.order() {
			if d.tooSmall(floor) {
				s.log.Info("deployment passed over: the request may not fit its context", "request_id", cl.id,
					"deployment", d.ID, "need_tokens", need, "context_tokens", d.MaxContextTokens)
				small = append(small, d)
			} else if d.resting(now) {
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
	// classes 3 and 4 of the order above
	slices.SortStableFunc(small, func(a, b *Deployment) int {
		ar, br := a.resting(now), b.resting(now)
		switch {
		case ar == br:
			return 0
		case ar:
			return 1
		}
		return -1
	})
	likely := cl.contextNeed(usageBytesPerToken)
	var hopeless []*Deployment
	for _, d := range small {
		if likely > d.MaxContextTokens {
			hopeless = append(hopeless, d)
		} else if try(d) {
			return answered()
		}
	}
	slices.SortStableFunc(hopeless, func(a, b *Deployment) int { return b.MaxContextTokens - a.MaxContextTokens })
	for _, d := range hopeless {
		if !cl.called && try(d) {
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
	if cl.hold != nil {
		cl.price = s.price(role.alias)
		in, out := s.attemptParts(cl, role)
		if !cl.runs.cover(cl.hold, spendOf(in, out, cl.price), cl.price) {
			s.log.Info("deployment skipped: run budget", "request_id", cl.id, "deployment", d.ID)
			return false
		}
		cl.emitted, cl.names = 0, nil
	}
	d.inflight.Add(1)
	res := s.attempt(w, r, cl, d)
	d.inflight.Add(-1)
	if res.stopped {
		cl.stopped = true
		return true
	}
	s.counters.attempt(role.alias, d.ID, res.answered)
	s.streamOutcome(cl, role, d, res)
	switch {
	case res.wrongModel:
		s.refusedModel(cl, role, d, res)
	case !res.answered && res.unsupported == nil:
		cl.otherFailure = true
	}
	if res.emptyStream {
		cl.streamEr = clip("deployment "+d.ID+": "+res.reason, 2*maxExcerptBytes)
	}
	if res.upstreamOK && (!res.answered || res.code == errOverloaded.code) {
		// the reply was discarded: charge the attempt what it reserved (settled in record)
		in, out := s.attemptParts(cl, role)
		tokens := in + out
		if res.hungUp {
			tokens = res.usage.total()
			if cl.hold != nil {
				in, out = cl.hold.charge(res.usage)
			}
		}
		if cl.hold != nil {
			cl.runs.charge(cl.hold, spendOf(in, out, cl.price))
		}
		cl.discarded = append(cl.discarded, spent{role: role.alias, tokens: tokens})
	}
	if res.answered {
		cl.status, cl.errorCode, cl.servedRole, cl.deployment = res.status, res.code, role.alias, d.ID
		cl.usage, cl.ttft, cl.upstreamEr, cl.lengthStop = res.usage, res.ttft, res.upstreamErr, res.lengthStop
		cl.budget, cl.toolCalls = res.budget, res.toolCalls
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
