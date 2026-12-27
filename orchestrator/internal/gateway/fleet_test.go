// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fleetstop"
)

// The gateway's part of the fleet stop (ADR-0047 decision 11), through the real HTTP server.

const stopKey = "fleet-stop-key-0123456789abcdef0123456789"

func init() { testEnv["HNX_SECRET_STOP"] = stopKey }

type fleetFixture struct {
	*fixture
	stopFile, flag string
}

// newFleet is a fixture whose agent-a is bound to run tokens (required), local-b is a plain
// service key, and which has both switches.
func newFleet(t *testing.T, edit ...func(cfg map[string]any)) *fleetFixture {
	t.Helper()
	dir := t.TempDir()
	ff := &fleetFixture{stopFile: filepath.Join(dir, "stop"), flag: filepath.Join(dir, "flag")}
	edit = append([]func(map[string]any){func(cfg map[string]any) {
		cfg["fleet_stop_key_env"] = "HNX_SECRET_STOP"
		keys := cfg["keys"].([]any)
		keys[1].(map[string]any)["limits"] = nil
	}}, edit...)
	ff.fixture = newFixtureOpts(t, func(o *Options) { o.Fleet = fleetstop.NewScoped(ff.stopFile, ff.flag) }, edit...)
	return ff
}

func (f *fleetFixture) stop(scope string) {
	f.t.Helper()
	if r := f.do("POST", "/admin/fleet/stop?scope="+scope, stopKey, nil); r.status != 200 {
		f.t.Fatalf("stop: %d %s", r.status, r.body)
	}
}

func (f *fleetFixture) upstreamCalls() int {
	return len(f.up1.calls()) + len(f.up2.calls()) + len(f.up3.calls()) + len(f.anth.calls())
}

func (f *fleetFixture) wantStopped(r reply) {
	f.t.Helper()
	wantRefusal(f.t, r, 403, "fleet_stopped")
}

func (f *fleetFixture) wantServed(r reply) {
	f.t.Helper()
	if r.status != 200 {
		f.t.Errorf("%d %s, want 200", r.status, r.body)
	}
}

// optionalKey makes local-b a backend-level key that carries agent traffic.
func optionalKey(cfg map[string]any) {
	cfg["run_token_keys"] = map[string]any{"k1": "HNX_SECRET_RUN1"}
	cfg["keys"].([]any)[1].(map[string]any)["run_binding"] = "optional"
}

func TestWhomTheFleetStopRefuses(t *testing.T) {
	f := newFleet(t)
	f.wantServed(f.chat(agentKey, "chat-a"))
	f.stop("agents")
	before := f.upstreamCalls()
	f.wantStopped(f.chat(agentKey, "chat-a"))
	f.wantStopped(f.do("GET", "/v1/models", agentKey, nil))
	// the Messages route answers in its own error form
	r := f.do("POST", "/v1/messages", "", `{"model":"chat-a","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}`, "x-api-key", agentKey)
	if typ, code := r.errCode(t); r.status != 403 || typ != "permission_error" || code != "fleet_stopped" || r.json(t)["type"] != "error" {
		t.Errorf("messages: %d %s", r.status, r.body)
	}
	if got := f.upstreamCalls(); got != before {
		t.Errorf("a refused call reached an upstream: %d calls, %d before", got, before)
	}
	f.wantServed(f.chat(localKey, "chat-b"))
	f.stop("all")
	f.wantStopped(f.chat(localKey, "chat-b"))
	f.wantServed(f.chat(adminKey, "chat-b"))
	for _, key := range []string{adminKey, telemetryKey} {
		f.wantServed(f.do("GET", "/metrics", key, nil))
		f.wantServed(f.do("GET", "/v1/usage?start=0&end=9", key, nil))
	}
	// a stop never narrows
	f.stop("agents")
	f.wantStopped(f.chat(localKey, "chat-b"))
	h := f.do("GET", "/healthz", "", nil).json(t)
	if h["fleet_stopped"] != true || h["scope"] != "all" || !strings.Contains(string(mustJSON(h["held_by"])), "stop-flag") {
		t.Errorf("healthz: %v", h)
	}
}

func TestAnOptionalKeyIsAnAgents(t *testing.T) {
	f := newFleet(t, optionalKey)
	f.wantServed(f.chat(localKey, "chat-b"))
	f.stop("agents")
	f.wantStopped(f.chat(localKey, "chat-b"))
}

// The fleet stop is judged before the run token and the in-flight cap.
func TestAStoppedFleetNeverAnswersSomethingElse(t *testing.T) {
	f := newFleet(t, bound(""), func(cfg map[string]any) {})
	f.server.inflight = newInFlight(1, 1)
	release, started := make(chan struct{}), make(chan struct{}, 1)
	f.up3.set(func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		started <- struct{}{}
		<-release
		openAIBackend("held")(w, r, body)
	})
	done := make(chan reply, 1)
	go func() { done <- f.chat(adminKey, "chat-b") }()
	<-started
	f.stop("all")
	f.wantStopped(f.chat(agentKey, "chat-a")) // no run token, and no slot
	close(release)
	// a call already sent upstream finishes
	f.wantServed(<-done)
}

func TestTheStopRoutesAndTheirKeys(t *testing.T) {
	f := newFleet(t)
	for _, c := range []struct {
		method, path, key string
		status            int
	}{
		{"POST", "/admin/fleet/stop", "", 401},
		{"POST", "/admin/fleet/stop", "not-a-key-0123456789abcdef0123456789", 401},
		{"POST", "/admin/fleet/stop", agentKey, 403},
		{"POST", "/admin/fleet/stop", localKey, 403},
		{"POST", "/admin/fleet/stop", telemetryKey, 403},
		{"POST", "/admin/fleet/start", agentKey, 403},
		{"POST", "/admin/fleet/start", localKey, 403},
		{"GET", "/admin/fleet", telemetryKey, 403},
		{"POST", "/admin/fleet/stop?scope=some", stopKey, 400},
		{"POST", "/admin/fleet/stop?scope=", stopKey, 400},
		{"GET", "/admin/fleet", stopKey, 200},
		{"POST", "/admin/fleet/stop", adminKey, 200},
		{"POST", "/admin/fleet/start", stopKey, 403},
		// the stop key does nothing else
		{"POST", "/v1/chat/completions", stopKey, 401},
		{"GET", "/v1/models", stopKey, 401},
		{"GET", "/v1/usage?start=0&end=9", stopKey, 401},
		{"GET", "/metrics", stopKey, 401},
	} {
		if r := f.do(c.method, c.path, c.key, nil); r.status != c.status {
			t.Errorf("%s %s: %d %s, want %d", c.method, c.path, r.status, r.body, c.status)
		}
	}
	if h := f.do("GET", "/healthz", "", nil).json(t); h["scope"] != "agents" {
		t.Errorf("a stop with no scope: %v", h)
	}
	r := f.do("POST", "/admin/fleet/start", adminKey, nil)
	if r.status != 200 || r.json(t)["fleet_stopped"] != false {
		t.Errorf("start: %d %s", r.status, r.body)
	}
	f.wantServed(f.chat(agentKey, "chat-a"))
}

func TestAGatewayWithoutTheSwitchesHasNoStop(t *testing.T) {
	f := newFixture(t)
	if r := f.do("POST", "/admin/fleet/stop", adminKey, nil); r.status != 404 {
		t.Errorf("stop: %d", r.status)
	}
	if h := f.do("GET", "/healthz", "", nil).json(t); h["fleet_stopped"] != nil || h["held_by"] != nil {
		t.Errorf("healthz: %v", h)
	}
}

// A stop between two attempts: no retry, no fallback, whichever attempt it follows.
func TestAStopBetweenAttemptsSendsNothingMore(t *testing.T) {
	for name, at := range map[string]int{"before the second deployment": 1, "before the fallback": 2} {
		t.Run(name, func(t *testing.T) {
			f := newFleet(t)
			fail := func(up *upstream, stop bool) {
				up.set(func(w http.ResponseWriter, r *http.Request, body map[string]any) {
					if stop {
						f.stop("agents")
					}
					status(503)(w, r, body)
				})
			}
			fail(f.up1, at == 1)
			fail(f.up2, at == 2)
			f.wantStopped(f.chat(agentKey, "chat-a"))
			if got := f.upstreamCalls(); got != at {
				t.Errorf("%d upstream calls, want %d", got, at)
			}
			recs := f.records()
			if len(recs) != 1 || recs[0]["error_code"] != "fleet_stopped" || recs[0]["status"] != float64(403) || recs[0]["cost_usd"] != nil {
				t.Errorf("records: %v", recs)
			}
		})
	}
}

// A call still on its way through admission when the stop comes reaches no deployment.
func TestAStopWhileACallWaitsInAdmission(t *testing.T) {
	f := newFleet(t)
	body := `{"model":"chat-a","messages":[{"role":"user","content":"hi"}]}`
	pr, pw := io.Pipe()
	done := make(chan reply, 1)
	go func() {
		req, _ := http.NewRequest("POST", f.gw.URL+"/v1/chat/completions", pr)
		req.Header.Set("Authorization", "Bearer "+agentKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- reply{}
			return
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		done <- reply{resp.StatusCode, resp.Header, data}
	}()
	if _, err := pw.Write([]byte(body[:10])); err != nil {
		t.Fatal(err)
	}
	// the call holds its slot: it is past the check after authentication
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		f.server.inflight.mu.Lock()
		n := f.server.inflight.total
		f.server.inflight.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the call never took a slot")
		}
	}
	f.stop("agents")
	_, _ = pw.Write([]byte(body[10:]))
	_ = pw.Close()
	f.wantStopped(<-done)
	if got := f.upstreamCalls(); got != 0 {
		t.Errorf("%d upstream calls", got)
	}
}

func TestTheSwitchesOfAGateway(t *testing.T) {
	// the stop file alone stops the agents, with no route called
	f := newFleet(t)
	if err := os.WriteFile(f.stopFile, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	f.wantStopped(f.chat(agentKey, "chat-a"))
	f.wantServed(f.chat(localKey, "chat-b"))
	// start clears the flag only, and says so
	r := f.do("POST", "/admin/fleet/start", adminKey, nil)
	if r.status != 200 || r.json(t)["fleet_stopped"] != true || r.json(t)["scope"] != "agents" {
		t.Errorf("start with a stop file: %d %s", r.status, r.body)
	}
	if err := os.Remove(f.stopFile); err != nil {
		t.Fatal(err)
	}
	f.wantServed(f.chat(agentKey, "chat-a"))

	// a restart stays stopped, with its scope
	f.stop("all")
	again := newFixtureOpts(t, func(o *Options) { o.Fleet = fleetstop.NewScoped(f.stopFile, f.flag) })
	wantRefusal(t, again.chat(localKey, "chat-b"), 403, "fleet_stopped")

	// a flag that cannot be read stops everything a key can do
	for name, make := range map[string]func() error{
		"a directory":  func() error { return os.Mkdir(f.flag, 0o755) },
		"half written": func() error { return os.WriteFile(f.flag, []byte("al"), 0o600) },
		"unreadable":   func() error { return os.WriteFile(f.flag, []byte("agents\n"), 0o000) },
	} {
		if name == "unreadable" && os.Geteuid() == 0 {
			continue
		}
		if err := os.RemoveAll(f.flag); err != nil {
			t.Fatal(err)
		}
		if err := make(); err != nil {
			t.Fatal(err)
		}
		if r := f.chat(localKey, "chat-b"); r.status != 403 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
		f.wantServed(f.chat(adminKey, "chat-b"))
	}
}

func TestAStopThatCannotBeStoredStillStops(t *testing.T) {
	f := newFleet(t)
	f.server.fleet = fleetstop.NewScoped("", filepath.Join(t.TempDir(), "gone", "flag"))
	r := f.do("POST", "/admin/fleet/stop", stopKey, nil)
	if _, code := r.errCode(t); r.status != 500 || code != "fleet_stop_not_stored" {
		t.Errorf("stop: %d %s", r.status, r.body)
	}
	f.wantStopped(f.chat(agentKey, "chat-a"))
}

func TestTheStopKeyIsNoOtherKey(t *testing.T) {
	cfg := baseConfig("http://a.example.com", "http://b.example.com", "http://c.example.com", "https://d.example.com")
	cfg["fleet_stop_key_env"] = "HNX_SECRET_STOP"
	parsed, err := ParseConfig(mustJSON(cfg))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"the admin key": adminKey, "an agent's": agentKey,
		"short": "short", "a provider's": testEnv["HNX_SECRET_PROVIDER"]} {
		env := map[string]string{}
		for k, v := range testEnv {
			env[k] = v
		}
		env["HNX_SECRET_STOP"] = value
		if _, err := LoadSecrets(parsed, envLookup(env)); err == nil {
			t.Errorf("a stop key that is %s is taken", name)
		}
	}
	cfg["fleet_stop_key_env"] = "HNX_SECRET_ADMIN"
	if _, err := ParseConfig(mustJSON(cfg)); err == nil {
		t.Error("a stop key in the admin key's variable is taken")
	}
}
