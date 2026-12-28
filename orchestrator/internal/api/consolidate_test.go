// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// timerAPI has the timer's token beside the others, one ordinary run (the caller's name the
// timer's, so no rule by submitter can open it) and one pass an operator started.
func timerAPI(t *testing.T) *testAPI {
	tokens := "tokens:\n  - {caller: timer, sha256: " + digest("tok-timer") + ", scopes: [consolidate]}\n" +
		"  - {caller: ops, sha256: " + digest("tok-ops") + ", scopes: [admin]}\n"
	auth, err := LoadAuthenticator(writeTokens(t, tokens, 0o600))
	if err != nil {
		t.Fatal(err)
	}
	a := newAPI(t, func(c *Config) {
		c.Auth = auth
		c.PassReady = func(string) bool { return true }
	})
	for id, purpose := range map[string]string{"own-run": "", "a-pass": "consolidate"} {
		j := &store.Job{RunID: id, AgentKey: "watcher", Priority: 50, State: store.StateRunning, CreatedAt: time.Now().UTC(),
			Purpose: purpose, SubmittedBy: "timer", IdempotencyKey: "key-" + id}
		if err := a.st.CreateJob(j); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

func TestConsolidateScope_SubmitsAPassAndNothingElse(t *testing.T) {
	a := timerAPI(t)
	code, ok, bad := a.submit("tok-timer", map[string]any{"agent_key": "watcher", "purpose": "consolidate", "idempotency_key": "now"})
	if code != http.StatusCreated {
		t.Fatalf("%d %+v", code, bad)
	}
	if code, j := a.getJob("tok-timer", ok.RunID); code != 200 || j.Purpose != "consolidate" {
		t.Fatalf("%d %+v", code, j)
	}
	before := len(a.jobs())
	pass := func(extra map[string]any) map[string]any {
		out := map[string]any{"agent_key": "watcher", "purpose": "consolidate"}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	for name, body := range map[string]map[string]any{
		"an ordinary job":               {"agent_key": "watcher", "task_description": "do it"},
		"an ordinary job by a used key": {"agent_key": "watcher", "idempotency_key": "key-own-run"},
		"a resubmit of a pass":          pass(map[string]any{"retry_of_run_id": "a-pass"}),
		"a resubmit of an ordinary run": {"agent_key": "watcher", "retry_of_run_id": "own-run"},
		"a priority":                    pass(map[string]any{"priority": 100}),
		"a dispatch profile":            pass(map[string]any{"profile_id": "other"}),
		"a routine":                     pass(map[string]any{"routine": true}),
	} {
		code, _, bad := a.submit("tok-timer", body)
		if code != http.StatusForbidden || bad.Reason != "passes_only" || len(a.jobs()) != before {
			t.Errorf("%s: %d %+v, %d jobs", name, code, bad, len(a.jobs()))
		}
	}
	// a key an ordinary run holds answers with no run id
	code, got, _ := a.submit("tok-timer", pass(map[string]any{"idempotency_key": "key-own-run"}))
	if code == http.StatusOK || got.RunID != "" {
		t.Errorf("a pass under an ordinary run's key: %d %+v", code, got)
	}
}

func TestConsolidateScope_ReadsPassesAndGets404ForAnyOtherRun(t *testing.T) {
	a := timerAPI(t)
	for _, query := range []string{"", "?agent=watcher", "?state=running"} {
		code, out := a.do(http.MethodGet, "/jobs"+query, "tok-timer", nil)
		var list ListJobsResponse
		if err := json.Unmarshal(out, &list); err != nil || code != 200 {
			t.Fatalf("%d %s %v", code, out, err)
		}
		var ids []string
		for _, j := range list.Jobs {
			ids = append(ids, j.RunID)
		}
		if !slices.Equal(ids, []string{"a-pass"}) {
			t.Errorf("list%s = %v", query, ids)
		}
	}
	for path, want := range map[string]int{
		"/jobs/a-pass": 200, "/jobs/a-pass/tool-calls": 200,
		"/jobs/own-run": 404, "/jobs/own-run/tool-calls": 404, "/jobs/none": 404,
	} {
		if code, out := a.do(http.MethodGet, path, "tok-timer", nil); code != want {
			t.Errorf("GET %s: %d %s, want %d", path, code, out, want)
		}
	}
}

func TestConsolidateScope_CancelsNothingAndReachesNoOtherRoute(t *testing.T) {
	a := timerAPI(t)
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/jobs/a-pass/cancel"}, {http.MethodPost, "/jobs/own-run/cancel"},
		{http.MethodGet, "/admin/queue-summary"}, {http.MethodGet, "/metrics"},
		{http.MethodPost, "/admin/fleet/stop"}, {http.MethodPost, "/admin/reload-profiles"},
	} {
		if code, out := a.do(c.method, c.path, "tok-timer", nil); code != http.StatusForbidden && code != http.StatusNotFound {
			t.Errorf("%s %s: %d %s", c.method, c.path, code, out)
		} else if strings.HasPrefix(c.path, "/jobs") && code != http.StatusForbidden {
			t.Errorf("%s %s: %d, want 403", c.method, c.path, code)
		}
	}
	for _, id := range []string{"a-pass", "own-run"} {
		if j, err := a.st.GetJob(id); err != nil || j.State != store.StateRunning {
			t.Errorf("%s: %v %v", id, j, err)
		}
	}
	if code, _ := a.as("profile:watcher", http.MethodGet, "/jobs", "tok-timer", nil); code != http.StatusForbidden {
		t.Errorf("naming an actor: %d", code)
	}
}

func TestConsolidateScope_StandsAloneInAToken(t *testing.T) {
	for _, extra := range []string{"admin", "jobs", "read", "status"} {
		tokens := "tokens:\n  - {caller: timer, sha256: " + digest("t") + ", scopes: [consolidate, " + extra + "]}\n"
		if _, err := LoadAuthenticator(writeTokens(t, tokens, 0o600)); err == nil || !strings.Contains(err.Error(), "stands alone") {
			t.Errorf("with %s: %v", extra, err)
		}
	}
}
