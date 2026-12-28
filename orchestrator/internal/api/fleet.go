// SPDX-License-Identifier: Apache-2.0

package api

import (
	"log"
	"net/http"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fleetstop"
)

// Fleet is the fleet stop the API serves (queue.Fleet).
type Fleet interface {
	State() fleetstop.State
	Unless(admit func()) fleetstop.State
	Stop() error
	Start() error
}

func refuseStopped(w http.ResponseWriter) {
	submitError(w, http.StatusServiceUnavailable, SubmitError{Reason: "fleet_stopped",
		Error: "the fleet is stopped: no job is accepted until the operator starts it"})
}

// RecallHealth is the recall waker (recall.Waker).
type RecallHealth interface {
	Health() (known bool, lastAnswer time.Time)
}

type recallHealth struct {
	Known      bool       `json:"known"`
	LastAnswer *time.Time `json:"last_answer,omitempty"`
}

// handleHealth is open: whether the fleet is stopped and which switch holds it, and whether the
// incident recalls are known (no name of one).
func handleHealth(f Fleet, recalls RecallHealth) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		var heard *recallHealth
		if recalls != nil {
			known, last := recalls.Health()
			heard = &recallHealth{Known: known}
			if !last.IsZero() {
				heard.LastAnswer = &last
			}
		}
		writeJSON(w, http.StatusOK, struct {
			Status string `json:"status"`
			fleetstop.State
			Recall *recallHealth `json:"recall,omitempty"`
		}{"ok", f.State(), heard})
	}
}

func handleFleetStatus(f Fleet) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, f.State()) }
}

// The stop and start routes are the authenticated admin API's: with authentication off any local
// process, an agent's session included, could call them.
const fleetNeedsAuth = "the fleet routes need API authentication: create or remove the stop file on the host"

func handleFleetStop(f Fleet, authOff bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if authOff {
			http.Error(w, fleetNeedsAuth, http.StatusForbidden)
			return
		}
		if err := f.Stop(); err != nil {
			log.Printf("api: fleet stop by %q: %v", callerOrAnonymous(r), err)
			http.Error(w, "stopped, but the stop could not be stored and a restart would lose it: create the stop file on the host", http.StatusInternalServerError)
			return
		}
		log.Printf("api: fleet stopped by %q", callerOrAnonymous(r))
		writeJSON(w, http.StatusOK, f.State())
	}
}

// handleFleetStart clears the flag; the answer says whether a stop file still holds the fleet.
func handleFleetStart(f Fleet, authOff bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if authOff {
			http.Error(w, fleetNeedsAuth, http.StatusForbidden)
			return
		}
		if err := f.Start(); err != nil {
			log.Printf("api: fleet start by %q: %v", callerOrAnonymous(r), err)
			http.Error(w, "the stop flag could not be cleared: the fleet stays stopped (see the controller's log)", http.StatusInternalServerError)
			return
		}
		log.Printf("api: fleet start by %q", callerOrAnonymous(r))
		writeJSON(w, http.StatusOK, f.State())
	}
}
