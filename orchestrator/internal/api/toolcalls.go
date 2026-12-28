// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// ToolCallsResponse is GET /jobs/{id}/tool-calls's body: what the controller kept of the tool
// calls the run's runner reported (ADR-0047 decision 3), names and numbers only. Verified is
// always false: an entry is the runtime's own claim.
type ToolCallsResponse struct {
	RunID    string          `json:"run_id"`
	Verified bool            `json:"verified"`
	Reported int             `json:"reported"`
	Calls    json.RawMessage `json:"calls"`
	LeftOut  int             `json:"left_out"`
	Refused  int             `json:"refused"`
	Unknown  int             `json:"unknown"`
	// LowerBound says that more calls were left out than LeftOut and Reported count.
	LowerBound bool `json:"lower_bound"`
}

// handleToolCalls serves a run's tool calls to whoever may read the run, and to a read token,
// which lists every run and gets no task or answer here either. A request that names an actor
// gets that actor's runs only, with a read token too (listFilter's rule).
func handleToolCalls(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		j, err := s.GetJob(r.PathValue("id"))
		if err == nil {
			p, _ := principalFrom(r.Context())
			byRead := p.read && (p.actor == "" || p.actor == j.OnBehalfOf)
			if !byRead && !mayAccessJob(r.Context(), j.SubmittedBy, j.OnBehalfOf) {
				err = store.ErrNotFound
			}
		}
		var stored string
		if err == nil {
			stored, err = s.ToolEntries(j.RunID)
		}
		out := ToolCallsResponse{}
		if err == nil && stored != "" {
			err = json.Unmarshal([]byte(stored), &out)
		}
		switch {
		case errors.Is(err, store.ErrNotFound):
			http.Error(w, "job not found", http.StatusNotFound)
			return
		case err != nil:
			log.Printf("api: tool calls: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		out.RunID, out.Verified = j.RunID, false
		if len(out.Calls) == 0 {
			out.Calls = json.RawMessage("[]")
		}
		writeJSON(w, http.StatusOK, out)
	}
}
