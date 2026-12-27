// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"
)

// The coordinator's handoff (examples/coordinator, ADR-0035) gives a replayed report the same
// params, its idempotency_key among them: the controller takes one job for them.
func TestSubmit_AReplayedCoordinatorDispatchIsOneJob(t *testing.T) {
	raw, err := os.ReadFile("../../../examples/coordinator/handoff.json")
	if err != nil {
		t.Fatal(err)
	}
	var decl struct {
		Actions []struct {
			Action string         `json:"action"`
			Params map[string]any `json:"params"`
		} `json:"actions"`
	}
	if err := json.Unmarshal(raw, &decl); err != nil {
		t.Fatal(err)
	}
	if len(decl.Actions) != 1 || decl.Actions[0].Action != "agent.job.submit" {
		t.Fatalf("actions = %+v", decl.Actions)
	}
	body := decl.Actions[0].Params
	if body["agent_key"] != "$output.dispatch.agent_key" || body["idempotency_key"] != "$request_id" {
		t.Fatalf("params = %v", body)
	}
	body["agent_key"] = "watcher"
	body["idempotency_key"] = "ho-0123456789012345678901234567890123456789"

	a := newAPI(t, nil)
	code, first, _ := a.submit("", body)
	if code != http.StatusCreated {
		t.Fatal(code)
	}
	code, again, _ := a.submit("", body)
	if code != http.StatusOK || again.RunID != first.RunID {
		t.Fatalf("replay = %d %+v", code, again)
	}
}
