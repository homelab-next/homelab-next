// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// The queue summary gives the oldest queued job's age to every reader of it, and its run id only
// to a request GET /jobs would list that job to.
func TestAuth_QueueSummaryNamesOnlyAListableRun(t *testing.T) {
	a := newAPI(t, func(c *Config) { c.Auth = actorTokens(t) })
	_, mine, _ := a.submit("tok-plain", map[string]any{"agent_key": "watcher"})
	check := func(actor, token string, named bool) {
		t.Helper()
		code, out := a.as(actor, http.MethodGet, "/admin/queue-summary", token, nil)
		var sum store.QueueSummary
		if err := json.Unmarshal(out, &sum); code != http.StatusOK || err != nil {
			t.Fatalf("%s as %q: %d %v", token, actor, code, err)
		}
		want := ""
		if named {
			want = mine.RunID
		}
		if sum.OldestQueuedRunID != want || sum.OldestQueuedAgeSeconds <= 0 {
			t.Errorf("%s as %q: id %q (want %q), age %v", token, actor, sum.OldestQueuedRunID, want, sum.OldestQueuedAgeSeconds)
		}
	}
	for _, token := range []string{"tok-boss", "tok-ops", "tok-hub", "tok-desk"} {
		check("", token, true)
	}
	// a request that names an actor reaches that actor's jobs only, whatever else the token may do
	check("someone", "tok-boss", false)
	check("someone", "tok-desk", false)
}

// A status scope reads no job: it gets no other caller's run id, with or without a jobs scope.
func TestAuth_QueueSummaryForAStatusToken(t *testing.T) {
	a := newAPI(t, func(c *Config) {
		c.Auth = tokens(t, map[string][]string{"alice": {"jobs", "status"}, "bob": {"jobs", "status"}, "page": {"status"}})
	})
	_, mine, _ := a.submit("tok-alice", map[string]any{"agent_key": "watcher"})
	for token, want := range map[string]string{"tok-alice": mine.RunID, "tok-bob": "", "tok-page": ""} {
		_, out := a.do(http.MethodGet, "/admin/queue-summary", token, nil)
		var sum store.QueueSummary
		if err := json.Unmarshal(out, &sum); err != nil {
			t.Fatal(err)
		}
		if sum.OldestQueuedRunID != want || sum.OldestQueuedAgeSeconds <= 0 {
			t.Errorf("%s: id %q (want %q), age %v", token, sum.OldestQueuedRunID, want, sum.OldestQueuedAgeSeconds)
		}
	}
}
