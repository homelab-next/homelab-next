// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

func passAPI(t *testing.T) *testAPI {
	return newAPI(t, func(c *Config) {
		c.Auth = actorTokens(t)
		c.PassReady = func(agent string) bool { return agent == "watcher" }
	})
}

// post submits body for actor and returns the status and the answer.
func (a *testAPI) post(actor, token string, body map[string]any) (int, []byte) {
	a.t.Helper()
	return a.as(actor, http.MethodPost, "/jobs", "tok-"+token, body)
}

func (a *testAPI) jobs() []*store.Job {
	a.t.Helper()
	js, err := a.st.ListJobs(store.ListFilter{Limit: 100})
	if err != nil {
		a.t.Fatal(err)
	}
	return js
}

func TestPassSubmit_OnlyAnAdminNamingNoActorSetsAPurpose(t *testing.T) {
	pass := map[string]any{"agent_key": "watcher", "purpose": "consolidate"}
	for name, c := range map[string]struct{ actor, token string }{
		"a jobs caller":                             {"", "plain"},
		"an agent principal":                        {"profile:watcher", "broker"},
		"the coordinator's actor":                   {"profile:workflow-agents", "broker"},
		"an admin asking for an actor":              {"profile:workflow-agents", "boss"},
		"a read and jobs caller with a name":        {"person", "desk"},
		"a jobs caller with names, unnamed":         {"", "broker"},
		"an admin that may name one and names none": {"", "boss"},
	} {
		t.Run(name, func(t *testing.T) {
			a := passAPI(t)
			code, out := a.post(c.actor, c.token, pass)
			if code != http.StatusForbidden || len(a.jobs()) != 0 {
				t.Fatalf("%d %s, %d jobs", code, out, len(a.jobs()))
			}
		})
	}
	a := passAPI(t)
	code, ok, bad := a.submit("tok-ops", pass)
	if code != http.StatusCreated {
		t.Fatalf("admin: %d %+v", code, bad)
	}
	if _, j := a.getJob("tok-ops", ok.RunID); j.Purpose != "consolidate" || j.TaskDescription != "" {
		t.Errorf("job = purpose %q task %q", j.Purpose, j.TaskDescription)
	}
	_, list := a.as("", http.MethodGet, "/jobs", "tok-ops", nil)
	if !strings.Contains(string(list), `"purpose":"consolidate"`) {
		t.Errorf("the list does not say which row is a pass: %s", list)
	}
}

func TestPassSubmit_WithAuthenticationOffNobodySetsAPurpose(t *testing.T) {
	a := newAPI(t, func(c *Config) { c.PassReady = func(string) bool { return true } })
	if code, _, _ := a.submit("", map[string]any{"agent_key": "watcher", "purpose": "consolidate"}); code != http.StatusForbidden {
		t.Fatalf("%d", code)
	}
}

func TestPassSubmit_RefusesATaskAnotherPurposeAndAProfileWithoutAPack(t *testing.T) {
	a := passAPI(t)
	for name, c := range map[string]struct {
		body   map[string]any
		code   int
		reason string
	}{
		"a task":          {map[string]any{"agent_key": "watcher", "purpose": "consolidate", "task_description": "x"}, 400, "task_with_purpose"},
		"another purpose": {map[string]any{"agent_key": "watcher", "purpose": "audit"}, 400, "unknown_purpose"},
		"no pack":         {map[string]any{"agent_key": "collector", "purpose": "consolidate"}, 422, "pack_off"},
		"a shadow pass":   {map[string]any{"agent_key": "watcher", "purpose": "consolidate", "shadow": true}, 400, "shadow_with_purpose"},
	} {
		code, _, bad := a.submit("tok-ops", c.body)
		if code != c.code || bad.Reason != c.reason || len(a.jobs()) != 0 {
			t.Errorf("%s: %d %q, %d jobs", name, code, bad.Reason, len(a.jobs()))
		}
	}
	none := newAPI(t, func(c *Config) { c.Auth = actorTokens(t) })
	if code, _, _ := none.submit("tok-ops", map[string]any{"agent_key": "watcher", "purpose": "consolidate"}); code != 422 {
		t.Errorf("with no PassReady: %d", code)
	}
}

func TestPassResubmit_CannotAddOrChangeAPurposeAndKeepsTheParents(t *testing.T) {
	a := passAPI(t)
	a.failed("parent-plain", "watcher", store.FailureStall, "ops")
	_, _, bad := a.submit("tok-ops", map[string]any{"agent_key": "watcher", "retry_of_run_id": "parent-plain", "purpose": "consolidate"})
	if bad.Reason != store.RefusePayloadOverride {
		t.Errorf("adding one: %+v", bad)
	}
	parent := &store.Job{RunID: "parent-pass", AgentKey: "watcher", Priority: 50, State: store.StateRunning,
		Purpose: "consolidate", SubmittedBy: "plain"}
	if err := a.st.CreateJob(parent); err != nil {
		t.Fatal(err)
	}
	if err := a.st.UpdateStateClass("parent-pass", store.StateRunning, store.StateFailed, store.FailureStall); err != nil {
		t.Fatal(err)
	}
	retry := map[string]any{"agent_key": "watcher", "retry_of_run_id": "parent-pass"}
	// even the run's own submitter, with no admin scope
	if code, _, bad := a.submit("tok-plain", retry); code != http.StatusForbidden || bad.Reason != store.RefusePassCaller {
		t.Errorf("a jobs caller: %d %+v", code, bad)
	}
	// a shadow pass would write memory: not by a resubmit either
	for _, c := range []struct {
		purpose string
		code    int
		reason  string
	}{{"consolidate", http.StatusBadRequest, "shadow_with_purpose"}, {"", http.StatusUnprocessableEntity, store.RefusePayloadOverride}} {
		body := map[string]any{"agent_key": "watcher", "retry_of_run_id": "parent-pass", "shadow": true}
		if c.purpose != "" {
			body["purpose"] = c.purpose
		}
		if code, _, bad := a.submit("tok-ops", body); code != c.code || bad.Reason != c.reason {
			t.Errorf("a shadow resubmit, purpose %q: %d %+v", c.purpose, code, bad)
		}
	}
	code, ok, bad := a.submit("tok-ops", retry)
	if code != http.StatusCreated {
		t.Fatalf("admin: %d %+v", code, bad)
	}
	if _, j := a.getJob("tok-ops", ok.RunID); j.Purpose != "consolidate" {
		t.Errorf("the retry's purpose = %q", j.Purpose)
	}
}

func TestPassSubmit_AReplayedKeyOfAPassIsNoOrdinarySubmit(t *testing.T) {
	a := passAPI(t)
	pass := map[string]any{"agent_key": "watcher", "purpose": "consolidate", "idempotency_key": "k1"}
	_, first, _ := a.submit("tok-ops", pass)
	code, again, _ := a.submit("tok-ops", pass)
	if code != http.StatusOK || again.RunID != first.RunID {
		t.Errorf("the same submit again: %d %q, first %q", code, again.RunID, first.RunID)
	}
	code, _, bad := a.submit("tok-ops", map[string]any{"agent_key": "watcher", "idempotency_key": "k1"})
	if code != http.StatusUnprocessableEntity || bad.Reason != "idempotency_key_mismatch" {
		t.Errorf("without the purpose: %d %+v", code, bad)
	}
}
