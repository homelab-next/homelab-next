// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fleetstop"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

type heard struct{ known bool }

func (h heard) Health() (bool, time.Time) {
	return h.known, time.Date(2026, 1, 15, 9, 0, 0, 0, time.UTC)
}

func TestAJobSaysItsRecallAndWhetherAScheduleStartedIt(t *testing.T) {
	var st *store.Store
	a := newAPI(t, func(c *Config) { st = c.Store })
	if err := st.EnableRecall(); err != nil {
		t.Fatal(err)
	}
	code, out := a.do(http.MethodPost, "/jobs", "", map[string]any{"agent_key": "watcher", "idempotency_key": "k", "routine": true})
	var sub SubmitResponse
	if code != 201 || json.Unmarshal(out, &sub) != nil {
		t.Fatalf("submit: %d %s", code, out)
	}
	if err := st.SetRunRecall(sub.RunID, "r.md"); err != nil {
		t.Fatal(err)
	}
	if j, err := st.GetJob(sub.RunID); err != nil || !j.Routine {
		t.Fatalf("the mark is not stored: %+v %v", j, err)
	}
	a.expect(200, http.MethodGet, "/jobs/"+sub.RunID, "", nil, `"recall":"r.md"`, `"routine":true`)
	a.expect(200, http.MethodGet, "/jobs", "", nil, `"routine":true`)
}

func TestHealthSaysWhetherTheRecallsAreKnown(t *testing.T) {
	for _, known := range []bool{true, false} {
		stop := filepath.Join(t.TempDir(), "stop")
		b := newAPI(t, func(c *Config) {
			c.Fleet, c.Recall = switches{fleetstop.New(stop, c.Store.FleetFlag())}, heard{known}
		})
		want := `"recall":{"known":false,"last_answer":"2026-01-15T09:00:00Z"}`
		if known {
			want = `"recall":{"known":true,"last_answer":"2026-01-15T09:00:00Z"}`
		}
		b.expect(200, http.MethodGet, "/health", "", nil, `"status":"ok"`, want)
	}
}
