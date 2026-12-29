// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
	"testing"
)

// scrape reads GET /metrics with key and returns its samples by series line (name{labels}).
func (f *fixture) scrape(key string) map[string]float64 {
	f.t.Helper()
	f.waitIdle()
	r := f.do("GET", "/metrics", key, nil)
	if r.status != 200 || !strings.HasPrefix(r.header.Get("Content-Type"), "text/plain; version=0.0.4") {
		f.t.Fatalf("/metrics: %d %q %s", r.status, r.header.Get("Content-Type"), r.body)
	}
	out := map[string]float64{}
	sc := bufio.NewScanner(bytes.NewReader(r.body))
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.LastIndexByte(line, ' ')
		v, err := strconv.ParseFloat(line[i+1:], 64)
		if err != nil {
			f.t.Fatalf("bad sample %q", line)
		}
		out[line[:i]] = v
	}
	return out
}

func req(role, outcome string) string {
	return metricRequests + `{outcome="` + outcome + `",role="` + role + `"}`
}

func att(role, deployment, result string) string {
	return metricAttempts + `{deployment="` + deployment + `",result="` + result + `",role="` + role + `"}`
}

// Every configured role starts with all four outcomes at 0, and every deployment with both
// results at 0: a role that never succeeded has an ok series of 0, never an absent one (LL-659).
func TestGatewayMetricsStartAtZero(t *testing.T) {
	f := newFixture(t)
	got := f.scrape(adminKey)
	for _, role := range []string{"chat-a", "chat-b", "cloud", "embed"} {
		for _, o := range outcomes {
			if v, ok := got[req(role, o)]; !ok || v != 0 {
				t.Errorf("%s: %v %v", req(role, o), v, ok)
			}
		}
	}
	for _, d := range [][2]string{{"chat-a", "chat-a-1"}, {"chat-a", "chat-a-2"}, {"chat-b", "chat-b-1"},
		{"embed", "embed-1"}, {"cloud", "cloud-1"}} {
		for _, r := range attemptResults {
			if v, ok := got[att(d[0], d[1], r)]; !ok || v != 0 {
				t.Errorf("%s: %v %v", att(d[0], d[1], r), v, ok)
			}
		}
	}
	if v, ok := got["hnx_gateway_usage_records_dropped_total"]; !ok || v != 0 {
		t.Errorf("dropped: %v %v", v, ok)
	}
	// plus each deployment's empty-stream, broken-stream and resting series, and the prompt refusals
	// of the one role that leaves the lab
	if want := 4*len(outcomes) + 5*len(attemptResults) + 5*3 + 1 + 1; len(got) != want {
		t.Errorf("%d series, want %d: %v", len(got), want, got)
	}
}

// The LL-659 shape: a role whose every deployment fails answers 502, and only its error series
// grows; a success, a refusal and a hang-up each land in their own outcome, and the attempts say
// which deployment failed.
func TestGatewayMetricsCountOutcomes(t *testing.T) {
	f := newFixture(t)
	f.up3.set(status(500)) // chat-b-1 (and embed-1)
	for i := 0; i < 3; i++ {
		if r := f.chat(agentKey, "chat-b"); r.status != 502 {
			t.Fatalf("chat-b: %d %s", r.status, r.body)
		}
	}
	if r := f.chat(agentKey, "chat-a"); r.status != 200 {
		t.Fatalf("chat-a: %d", r.status)
	}
	f.up1.set(status(503)) // chat-a-1 fails, chat-a-2 serves
	if r := f.chat(agentKey, "chat-a"); r.status != 200 {
		t.Fatalf("chat-a failover: %d", r.status)
	}
	if r := f.chat(localKey, "cloud"); r.status != 403 { // scope: the key may not call it
		t.Fatalf("refusal: %d", r.status)
	}
	got := f.scrape(telemetryKey)
	want := map[string]float64{
		req("chat-b", outcomeError): 3, req("chat-b", outcomeOK): 0,
		req("chat-a", outcomeOK): 2, req("chat-a", outcomeError): 0,
		req("cloud", outcomeRefused): 1, req("cloud", outcomeOK): 0,
		att("chat-b", "chat-b-1", attemptFailed): 3, att("chat-b", "chat-b-1", attemptAnswered): 0,
		att("chat-a", "chat-a-1", attemptAnswered): 1, att("chat-a", "chat-a-1", attemptFailed): 1,
		att("chat-a", "chat-a-2", attemptAnswered): 1, att("cloud", "cloud-1", attemptAnswered): 0,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
}

// An unknown role is a 400 and adds no series: every label value comes from the config.
func TestGatewayMetricsBounded(t *testing.T) {
	f := newFixture(t)
	before := len(f.scrape(adminKey))
	for _, m := range []string{"no-such-role", `x"} 1`, strings.Repeat("r", 200)} {
		if r := f.chat(agentKey, m); r.status != 404 && r.status != 400 {
			t.Fatalf("%q: %d", m, r.status)
		}
	}
	if after := f.scrape(adminKey); len(after) != before {
		t.Fatalf("%d series after unknown roles, %d before", len(after), before)
	}
}

// /metrics needs the admin or telemetry key; a caller key is 403 and no key is 401.
func TestGatewayMetricsAuth(t *testing.T) {
	f := newFixture(t)
	if r := f.do("GET", "/metrics", "", nil); r.status != 401 {
		t.Fatalf("no key: %d", r.status)
	}
	r := f.do("GET", "/metrics", agentKey, nil)
	if typ, code := r.errCode(t); r.status != 403 || typ != "permission_error" || code != "route_not_allowed" {
		t.Fatalf("caller key: %d %s", r.status, r.body)
	}
	if r := f.do("POST", "/metrics", adminKey, nil); r.status != 404 {
		t.Fatalf("POST: %d", r.status)
	}
	f.scrape(adminKey)
	f.scrape(telemetryKey)
}

func TestOutcomeOf(t *testing.T) {
	for _, c := range []struct {
		status  int
		refused bool
		want    string
	}{
		{200, false, outcomeOK}, {204, false, outcomeOK}, {429, true, outcomeRefused}, {403, true, outcomeRefused},
		{499, false, outcomeClientGone}, {502, false, outcomeError}, {400, false, outcomeError}, {0, false, outcomeError},
	} {
		if got := outcomeOf(c.status, c.refused); got != c.want {
			t.Errorf("outcomeOf(%d, %v) = %s, want %s", c.status, c.refused, got, c.want)
		}
	}
}
