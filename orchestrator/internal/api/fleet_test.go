// SPDX-License-Identifier: Apache-2.0

package api

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fleetstop"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// switches is the API's Fleet without a scheduler.
type switches struct{ *fleetstop.Switch }

func fleetAPI(t *testing.T, flag fleetstop.Flag, auth bool) (*testAPI, string) {
	t.Helper()
	stop := filepath.Join(t.TempDir(), "stop")
	a := newAPI(t, func(c *Config) {
		if flag == nil {
			flag = c.Store.FleetFlag()
		}
		c.Fleet = switches{fleetstop.New(stop, flag)}
		if auth {
			c.Auth = tokens(t, map[string][]string{"op": {"admin"}, "stopper": {"stop"}, "submitter": {"jobs"}, "dash": {"status"}})
		}
	})
	return a, stop
}

func (a *testAPI) expect(code int, method, path, token string, body any, contains ...string) {
	a.t.Helper()
	got, out := a.do(method, path, token, body)
	if got != code {
		a.t.Fatalf("%s %s as %q: %d %s, want %d", method, path, token, got, out, code)
	}
	for _, s := range contains {
		if !strings.Contains(string(out), s) {
			a.t.Fatalf("%s %s: %s does not hold %s", method, path, out, s)
		}
	}
}

func TestTheStopKeyStopsAndReadsButNeverStarts(t *testing.T) {
	a, _ := fleetAPI(t, nil, true)
	job := map[string]any{"agent_key": "watcher", "idempotency_key": "k1"}
	a.expect(201, http.MethodPost, "/jobs", "tok-submitter", job)
	a.expect(200, http.MethodGet, "/health", "", nil, `"status":"ok"`, `"fleet_stopped":false`, `"held_by":[]`)
	for _, token := range []string{"tok-submitter", "tok-dash"} {
		a.expect(403, http.MethodPost, "/admin/fleet/stop", token, nil)
		a.expect(403, http.MethodPost, "/admin/fleet/start", token, nil)
	}
	a.expect(401, http.MethodPost, "/admin/fleet/stop", "", nil)
	a.expect(200, http.MethodPost, "/admin/fleet/stop", "tok-stopper", nil, `"fleet_stopped":true`, `"switch":"stop-flag"`)
	a.expect(200, http.MethodGet, "/admin/fleet", "tok-stopper", nil, `"fleet_stopped":true`)
	a.expect(200, http.MethodGet, "/admin/fleet", "tok-dash", nil, `"fleet_stopped":true`)
	a.expect(403, http.MethodPost, "/admin/fleet/start", "tok-stopper", nil)
	a.expect(403, http.MethodGet, "/jobs", "tok-stopper", nil)

	// every submit: a new one, a replay, a malformed one
	for _, body := range []any{job, map[string]any{"agent_key": "watcher"}, "{"} {
		a.expect(503, http.MethodPost, "/jobs", "tok-submitter", body, `"reason":"fleet_stopped"`)
	}
	// reading stays possible
	a.expect(200, http.MethodGet, "/jobs", "tok-submitter", nil)

	a.expect(200, http.MethodPost, "/admin/fleet/start", "tok-op", nil, `"fleet_stopped":false`)
	a.expect(200, http.MethodPost, "/jobs", "tok-submitter", job)
}

func TestAStartSaysWhenTheStopFileStillHolds(t *testing.T) {
	a, stop := fleetAPI(t, nil, true)
	if err := os.WriteFile(stop, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a.expect(200, http.MethodPost, "/admin/fleet/start", "tok-op", nil, `"fleet_stopped":true`, `"switch":"stop-file"`)
	a.expect(503, http.MethodPost, "/jobs", "tok-submitter", map[string]any{"agent_key": "watcher"})
}

type brokenFlag struct{ set bool }

func (b *brokenFlag) IsSet() (bool, error) { return false, nil }
func (b *brokenFlag) Set() error           { return errors.New("/var/secret is read-only") }
func (b *brokenFlag) Clear() error         { return errors.New("/var/secret is read-only") }

func TestAStopThatCannotBeStoredAnswersAnErrorAndStillStops(t *testing.T) {
	a, _ := fleetAPI(t, &brokenFlag{}, true)
	a.expect(500, http.MethodPost, "/admin/fleet/stop", "tok-op", nil, "stop file")
	a.expect(503, http.MethodPost, "/jobs", "tok-submitter", map[string]any{"agent_key": "watcher"})
	a.expect(500, http.MethodPost, "/admin/fleet/start", "tok-op", nil)
	if code, out := a.do(http.MethodGet, "/health", "", nil); strings.Contains(string(out), "secret") || code != 200 {
		t.Fatalf("health: %d %s", code, out)
	}
}

func TestWithoutAuthenticationNeitherStopNorStartIsServed(t *testing.T) {
	a, _ := fleetAPI(t, nil, false)
	a.expect(403, http.MethodPost, "/admin/fleet/stop", "", nil, "stop file")
	a.expect(403, http.MethodPost, "/admin/fleet/start", "", nil, "stop file")
	a.expect(200, http.MethodGet, "/admin/fleet", "", nil, `"fleet_stopped":false`)
}

// A submit that passed the first check while the stop arrived stores nothing: the second check is
// under the switch.
type stopsAfterTheFirstLook struct {
	switches
	t *testing.T
}

func (s stopsAfterTheFirstLook) State() fleetstop.State {
	st := s.switches.State()
	if err := s.Stop(); err != nil {
		s.t.Error(err)
	}
	return st
}

func TestASubmitThatRacesAStopStoresNothing(t *testing.T) {
	a := newAPI(t, func(c *Config) {
		c.Fleet = stopsAfterTheFirstLook{switches{fleetstop.New("", c.Store.FleetFlag())}, t}
	})
	a.expect(503, http.MethodPost, "/jobs", "", map[string]any{"agent_key": "watcher"}, "fleet_stopped")
	queued, err := a.st.ListByState(store.StateQueued)
	if err != nil || len(queued) != 0 {
		t.Fatalf("stored while stopped: %v, %v", queued, err)
	}
}

// A restart while stopped stays stopped: the flag is in the database.
func TestTheStoresFlagSurvivesAReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orch.db")
	for i, want := range []bool{false, true} {
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		s := fleetstop.New("", st.FleetFlag())
		if got := s.State().Stopped; got != want {
			t.Fatalf("open %d: stopped = %v", i, got)
		}
		if err := errors.Join(s.Stop(), s.Stop(), st.Close()); err != nil {
			t.Fatal(err)
		}
		if !s.State().Stopped {
			t.Fatal("a closed database reads as running")
		}
	}
}
