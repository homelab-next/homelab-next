// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"cmp"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/homelab-next/homelab-next/orchestrator/internal/metrics"
)

// The counters GET /metrics exposes. Names start hnx_gateway_ (the controller's are hnx_orchestrator_).
const (
	metricRequests = "hnx_gateway_requests_total"
	metricAttempts = "hnx_gateway_upstream_attempts_total"
	metricEmpty    = "hnx_gateway_upstream_empty_streams_total"
	metricBroken   = "hnx_gateway_upstream_broken_streams_total"
	metricResting  = "hnx_gateway_deployment_resting"
	metricWrong    = "hnx_gateway_upstream_wrong_model_total"
	metricPrompt   = "hnx_gateway_prompt_refused_total"
)

// Call outcomes (metricRequests' outcome label): every recorded call is exactly one.
const (
	outcomeOK         = "ok"          // a 2xx reply
	outcomeRefused    = "refused"     // the gateway's own admission refusal: scope, TLP or a limit
	outcomeClientGone = "client_gone" // the caller hung up before any deployment answered (499)
	outcomeError      = "error"       // anything else: every deployment failed, or an error reply
)

var outcomes = []string{outcomeOK, outcomeRefused, outcomeClientGone, outcomeError}

// Upstream attempt results (metricAttempts' result label).
const (
	attemptAnswered = "answered" // the deployment's reply went to the caller (whatever its status)
	attemptFailed   = "failed"   // the attempt failed and the next deployment or fallback was tried
)

var attemptResults = []string{attemptAnswered, attemptFailed}

type requestKey struct{ role, outcome string }

type attemptKey struct{ role, deployment, result string }

type deploymentKey struct{ role, deployment string }

type streamKey struct {
	role, deployment string
	broken           bool // failed after part of it reached the caller; else before
}

// counters are the gateway's per-role call outcomes and per-deployment attempt results since it
// started. Every label value comes from the config (a role alias, a deployment id) or a fixed set,
// so the series are bounded; a request naming an unknown role is a 400 and is never counted.
// Every (role, outcome) and (role, deployment, result) of the config starts at 0, so a role that
// has never succeeded has an ok series at 0 (not an absent one) and the first failure is an
// increase Prometheus sees, not the series' first sample (LL-659: a role answered only 502s for
// five days and nothing watched it).
type counters struct {
	mu       sync.Mutex
	requests map[requestKey]uint64
	attempts map[attemptKey]uint64
	streams  map[streamKey]uint64
	wrong    map[deploymentKey]uint64 // of the deployments with check_reply_model only
	prompts  map[string]uint64        // refusals by the prompt check, of the roles that leave the lab only
}

func newCounters(cfg *Config) *counters {
	c := &counters{requests: map[requestKey]uint64{}, attempts: map[attemptKey]uint64{}, streams: map[streamKey]uint64{},
		wrong: map[deploymentKey]uint64{}, prompts: map[string]uint64{}}
	if cfg == nil {
		return c
	}
	for alias, role := range cfg.Roles {
		for _, o := range outcomes {
			c.requests[requestKey{alias, o}] = 0
		}
		if role.LeavesLab {
			c.prompts[alias] = 0
		}
		for _, d := range role.Deployments {
			for _, r := range attemptResults {
				c.attempts[attemptKey{alias, d.ID, r}] = 0
			}
			c.streams[streamKey{alias, d.ID, false}] = 0
			c.streams[streamKey{alias, d.ID, true}] = 0
			if d.CheckReplyModel {
				c.wrong[deploymentKey{alias, d.ID}] = 0
			}
		}
	}
	return c
}

// outcomeOf classifies a recorded call.
func outcomeOf(status int, refused bool) string {
	switch {
	case refused:
		return outcomeRefused
	case status >= 200 && status < 300:
		return outcomeOK
	case status == statusClientGone:
		return outcomeClientGone
	}
	return outcomeError
}

func (c *counters) call(role string, status int, refused bool) {
	c.mu.Lock()
	c.requests[requestKey{role, outcomeOf(status, refused)}]++
	c.mu.Unlock()
}

func (c *counters) attempt(role, deployment string, answered bool) {
	r := attemptFailed
	if answered {
		r = attemptAnswered
	}
	c.mu.Lock()
	c.attempts[attemptKey{role, deployment, r}]++
	c.mu.Unlock()
}

func (c *counters) streamFailure(role, deployment string, broken bool) {
	c.mu.Lock()
	c.streams[streamKey{role, deployment, broken}]++
	c.mu.Unlock()
}

// writeStreams emits the two stream failure families, series sorted.
func (c *counters) writeStreams(m *metrics.Writer) {
	c.mu.Lock()
	keys := make([]streamKey, 0, len(c.streams))
	vals := map[streamKey]uint64{}
	for k, v := range c.streams {
		keys = append(keys, k)
		vals[k] = v
	}
	c.mu.Unlock()
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].role != keys[j].role {
			return keys[i].role < keys[j].role
		}
		return keys[i].deployment < keys[j].deployment
	})
	for _, f := range []struct {
		name, help string
		broken     bool
	}{
		{metricEmpty, "Streams that ended, broke or reported an error before any content, so the next deployment was tried.", false},
		{metricBroken, "Streams that failed after content had reached the caller, who got an error event.", true},
	} {
		m.Family(f.name, "counter", f.help)
		for _, k := range keys {
			if k.broken == f.broken {
				m.Sample(f.name, float64(vals[k]), metrics.Label{Name: "role", Value: k.role},
					metrics.Label{Name: "deployment", Value: k.deployment})
			}
		}
	}
}

func (c *counters) wrongModel(role, deployment string) {
	c.mu.Lock()
	c.wrong[deploymentKey{role, deployment}]++
	c.mu.Unlock()
}

// writeWrongModel emits the refused-reply family, series sorted; nothing at all when no
// deployment has check_reply_model.
func (c *counters) writeWrongModel(m *metrics.Writer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.wrong) == 0 {
		return
	}
	m.Family(metricWrong, "counter", "Replies refused because they named another model than the deployment's (check_reply_model).")
	keys := slices.SortedFunc(maps.Keys(c.wrong), func(a, b deploymentKey) int {
		return cmp.Or(strings.Compare(a.role, b.role), strings.Compare(a.deployment, b.deployment))
	})
	for _, k := range keys {
		m.Sample(metricWrong, float64(c.wrong[k]), metrics.Label{Name: "role", Value: k.role},
			metrics.Label{Name: "deployment", Value: k.deployment})
	}
}

func (c *counters) promptRefused(role string) {
	c.mu.Lock()
	c.prompts[role]++
	c.mu.Unlock()
}

// writePromptRefused emits the prompt refusals, series sorted; nothing at all when no role leaves
// the lab.
func (c *counters) writePromptRefused(m *metrics.Writer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.prompts) == 0 {
		return
	}
	m.Family(metricPrompt, "counter", "Calls the prompt check refused, by role: nothing was sent.")
	for _, role := range slices.Sorted(maps.Keys(c.prompts)) {
		m.Sample(metricPrompt, float64(c.prompts[role]), metrics.Label{Name: "role", Value: role})
	}
}

// writeResting emits 1 for a deployment that rests for its empty streams, else 0.
func (s *Server) writeResting(m *metrics.Writer) {
	m.Family(metricResting, "gauge", "1 while a deployment rests for an empty stream (it is then tried after the others the request fits).")
	if s.cfg == nil {
		return
	}
	now := s.now()
	for _, alias := range sortedKeys(s.cfg.Roles) {
		for _, d := range nonNil(s.cfg.Roles[alias]) {
			v := 0.0
			if d.resting(now) {
				v = 1
			}
			m.Sample(metricResting, v, metrics.Label{Name: "role", Value: alias}, metrics.Label{Name: "deployment", Value: d.ID})
		}
	}
}

// write emits both families in the Prometheus text format, series sorted, so a scrape is
// deterministic.
func (c *counters) write(m *metrics.Writer) {
	c.mu.Lock()
	reqs := make([]requestKey, 0, len(c.requests))
	for k := range c.requests {
		reqs = append(reqs, k)
	}
	atts := make([]attemptKey, 0, len(c.attempts))
	for k := range c.attempts {
		atts = append(atts, k)
	}
	sort.Slice(reqs, func(i, j int) bool {
		if reqs[i].role != reqs[j].role {
			return reqs[i].role < reqs[j].role
		}
		return reqs[i].outcome < reqs[j].outcome
	})
	sort.Slice(atts, func(i, j int) bool {
		a, b := atts[i], atts[j]
		if a.role != b.role {
			return a.role < b.role
		}
		if a.deployment != b.deployment {
			return a.deployment < b.deployment
		}
		return a.result < b.result
	})
	reqVals := make([]uint64, len(reqs))
	for i, k := range reqs {
		reqVals[i] = c.requests[k]
	}
	attVals := make([]uint64, len(atts))
	for i, k := range atts {
		attVals[i] = c.attempts[k]
	}
	c.mu.Unlock()

	m.Family(metricRequests, "counter", "Model calls the gateway recorded since it started, by requested role and outcome "+
		"(ok: 2xx; refused: scope, TLP or limit; client_gone: the caller hung up first; error: anything else).")
	for i, k := range reqs {
		m.Sample(metricRequests, float64(reqVals[i]), metrics.Label{Name: "role", Value: k.role},
			metrics.Label{Name: "outcome", Value: k.outcome})
	}
	m.Family(metricAttempts, "counter", "Attempts on one deployment since the gateway started, by the role tried, "+
		"the deployment and the result (answered: its reply went to the caller; failed: the next was tried).")
	for i, k := range atts {
		m.Sample(metricAttempts, float64(attVals[i]), metrics.Label{Name: "role", Value: k.role},
			metrics.Label{Name: "deployment", Value: k.deployment}, metrics.Label{Name: "result", Value: k.result})
	}
}

// metricsPage serves GET /metrics to the admin and telemetry keys (a caller key: 403). The page
// holds counts and the config's role and deployment names only: no key, owner or tag.
func (s *Server) metricsPage(w http.ResponseWriter, c *caller) {
	if c.kind == callerKey {
		errRoute.write(w)
		return
	}
	var b bytes.Buffer
	m := metrics.NewWriter(&b)
	s.counters.write(m)
	s.counters.writeStreams(m)
	s.counters.writeWrongModel(m)
	s.counters.writePromptRefused(m)
	s.writeResting(m)
	usage := "hnx_gateway_usage_records_dropped_total"
	m.Family(usage, "counter", "Usage records lost since the gateway started (a full queue or a write error).")
	var dropped uint64
	if s.usage != nil {
		dropped = s.usage.Dropped()
	}
	m.Sample(usage, float64(dropped))
	w.Header().Set("Content-Type", metrics.ContentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b.Bytes())
}
