// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// actorTokens: broker may name actors, plain may not; boss is an admin that may, ops one that
// may not, hub reads, desk reads and may name actors.
func actorTokens(t *testing.T) *Authenticator {
	t.Helper()
	var b strings.Builder
	b.WriteString("tokens:\n")
	for _, c := range []struct {
		name, scope string
		names       bool
	}{{"broker", "jobs", true}, {"plain", "jobs", false}, {"boss", "admin", true}, {"ops", "admin", false}, {"hub", "read", false}, {"desk", "jobs, read", true}} {
		b.WriteString("  - {caller: " + c.name + ", sha256: " + digest("tok-"+c.name) + ", scopes: [" + c.scope + "]")
		if c.names {
			b.WriteString(", names_actors: true")
		}
		b.WriteString("}\n")
	}
	a, err := LoadAuthenticator(writeTokens(t, b.String(), 0o600))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func actorAPI(t *testing.T) *testAPI {
	return newAPI(t, func(c *Config) { c.Auth = actorTokens(t) })
}

// as sends a request for actor ("" sends no header).
func (a *testAPI) as(actor, method, path, token string, body any) (int, []byte) {
	a.t.Helper()
	var headers []string
	if actor != "" {
		headers = []string{actor}
	}
	return a.headed(headers, method, path, token, body)
}

func (a *testAPI) headed(actors []string, method, path, token string, body any) (int, []byte) {
	a.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = strings.NewReader(string(raw))
	}
	req, err := http.NewRequest(method, a.srv.URL+path, rd)
	if err != nil {
		a.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for _, v := range actors {
		req.Header.Add(ActorHeader, v)
	}
	resp, err := a.srv.Client().Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

// submitAs submits one job of agent watcher and returns its run id.
func (a *testAPI) submitAs(actor, token, key string, want int) string {
	a.t.Helper()
	code, out := a.as(actor, http.MethodPost, "/jobs", token, map[string]any{"agent_key": "watcher", "idempotency_key": key})
	if code != want {
		a.t.Fatalf("submit for %q by %s: %d %s, want %d", actor, token, code, out, want)
	}
	var r SubmitResponse
	_ = json.Unmarshal(out, &r)
	return r.RunID
}

func (a *testAPI) listed(actor, token string) map[string]bool {
	a.t.Helper()
	code, out := a.as(actor, http.MethodGet, "/jobs", token, nil)
	if code != http.StatusOK {
		a.t.Fatalf("list for %q by %s: %d %s", actor, token, code, out)
	}
	var l ListJobsResponse
	_ = json.Unmarshal(out, &l)
	got := map[string]bool{}
	for _, j := range l.Jobs {
		got[j.RunID] = true
	}
	return got
}

// The tool calls of a run follow the list: who does not see the run gets a 404 for its calls.
func TestActor_ToolCallsOfAnotherActorsRunAreNotFound(t *testing.T) {
	a := actorAPI(t)
	run := a.submitAs("profile:alpha", "tok-broker", "k1", http.StatusCreated)
	path := "/jobs/" + run + "/tool-calls"
	for _, c := range []struct {
		actor, token string
		want         int
	}{
		{"profile:alpha", "tok-broker", http.StatusOK},
		{"profile:beta", "tok-broker", http.StatusNotFound},
		{"", "tok-broker", http.StatusNotFound},
		{"", "tok-hub", http.StatusOK},
		{"", "tok-desk", http.StatusOK},
		{"profile:alpha", "tok-desk", http.StatusOK},
		{"profile:beta", "tok-desk", http.StatusNotFound},
		{"", "tok-boss", http.StatusOK},
		{"profile:beta", "tok-boss", http.StatusNotFound},
	} {
		if code, out := a.as(c.actor, http.MethodGet, path, c.token, nil); code != c.want {
			t.Errorf("tool calls for %q by %s: %d %s, want %d", c.actor, c.token, code, out, c.want)
		}
		if seen := a.listed(c.actor, c.token)[run]; seen != (c.want == http.StatusOK) {
			t.Errorf("list for %q by %s shows the run: %v, its calls answer %d", c.actor, c.token, seen, c.want)
		}
	}
}

func TestActor_OnlyATokenTheFileNamesMayNameOne(t *testing.T) {
	a := actorAPI(t)
	for _, token := range []string{"tok-plain", "tok-ops", "tok-hub"} {
		if code, _ := a.as("profile:alpha", http.MethodGet, "/jobs", token, nil); code != http.StatusForbidden {
			t.Errorf("%s claimed an actor on a read: %d", token, code)
		}
	}
	a.submitAs("profile:alpha", "tok-plain", "k", http.StatusForbidden)
	a.submitAs("profile:alpha", "tok-ops", "k", http.StatusForbidden)
	if jobs, _ := a.st.ListJobs(store.ListFilter{Limit: 10}); len(jobs) != 0 {
		t.Errorf("a refused claim stored %d jobs", len(jobs))
	}
	// an open route asks for no token and reads no actor
	if code, _ := a.as("profile:alpha", http.MethodGet, "/healthz", "tok-plain", nil); code != http.StatusOK {
		t.Errorf("healthz: %d", code)
	}
}

func TestActor_TheHeaderIsOneShortName(t *testing.T) {
	a := actorAPI(t)
	for name, values := range map[string][]string{
		"empty": {""}, "space": {"two words"}, "twice": {"alpha", "beta"}, "comma": {"alpha,beta"}, "long": {strings.Repeat("a", 129)},
		"not ascii": {"alph\u00e1"},
	} {
		if code, out := a.headed(values, http.MethodGet, "/jobs", "tok-broker", nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
}

func TestLoadAuthenticator_NamesActorsNeedsAScopeThatSubmits(t *testing.T) {
	body := "tokens:\n  - {caller: hub, sha256: " + digest("x") + ", scopes: [read], names_actors: true}\n"
	if _, err := LoadAuthenticator(writeTokens(t, body, 0o600)); err == nil || !strings.Contains(err.Error(), "names_actors") {
		t.Errorf("a read token that names actors loaded: %v", err)
	}
}

func TestActor_ReadsReachOnlyTheNamedActorsRuns(t *testing.T) {
	a := actorAPI(t)
	mine := a.submitAs("profile:alpha", "tok-broker", "k1", http.StatusCreated)
	theirs := a.submitAs("profile:beta", "tok-broker", "k2", http.StatusCreated)
	none := a.submitAs("", "tok-broker", "k3", http.StatusCreated)

	_, unknown := a.as("profile:beta", http.MethodGet, "/jobs/0000", "tok-broker", nil)
	for who, c := range map[string]struct{ actor, token string }{
		"another actor": {"profile:beta", "tok-broker"}, "no actor": {"", "tok-broker"},
		"another token": {"", "tok-plain"}, "an admin naming another": {"profile:beta", "tok-boss"},
	} {
		code, out := a.as(c.actor, http.MethodGet, "/jobs/"+mine, c.token, nil)
		if code != http.StatusNotFound || string(out) != string(unknown) {
			t.Errorf("get by %s: %d %q, want the unknown run's answer %q", who, code, out, unknown)
		}
		code, out = a.as(c.actor, http.MethodPost, "/jobs/"+mine+"/cancel", c.token, nil)
		if code != http.StatusNotFound || string(out) != string(unknown) {
			t.Errorf("cancel by %s: %d %q", who, code, out)
		}
		if a.listed(c.actor, c.token)[mine] {
			t.Errorf("list by %s shows the run", who)
		}
	}
	if j, _ := a.st.GetJob(mine); j.State != store.StateQueued || j.OnBehalfOf != "profile:alpha" || j.SubmittedBy != "broker" {
		t.Errorf("job = %+v", j)
	}
	for who, c := range map[string]struct{ actor, token string }{
		"its actor": {"profile:alpha", "tok-broker"}, "an admin": {"", "tok-ops"}, "an admin naming it": {"profile:alpha", "tok-boss"},
	} {
		code, out := a.as(c.actor, http.MethodGet, "/jobs/"+mine, c.token, nil)
		var j JobResponse
		_ = json.Unmarshal(out, &j)
		if code != http.StatusOK || j.OnBehalfOf != "profile:alpha" || !a.listed(c.actor, c.token)[mine] {
			t.Errorf("%s: %d %s", who, code, out)
		}
	}
	if got := a.listed("profile:alpha", "tok-broker"); len(got) != 1 {
		t.Errorf("alpha lists %v", got)
	}
	if got := a.listed("", "tok-broker"); len(got) != 1 || !got[none] {
		t.Errorf("the broker without an actor lists %v", got)
	}
	if got := a.listed("", "tok-hub"); !got[mine] || !got[theirs] || !got[none] {
		t.Errorf("the read token lists %v", got)
	}
	if code, _ := a.as("profile:alpha", http.MethodPost, "/jobs/"+mine+"/cancel", "tok-broker", nil); code != http.StatusOK {
		t.Errorf("its actor's cancel: %d", code)
	}
}

func TestActor_AnIdempotencyKeyIsTheActorsOwn(t *testing.T) {
	a := actorAPI(t)
	first := a.submitAs("profile:alpha", "tok-broker", "same", http.StatusCreated)
	other := a.submitAs("profile:beta", "tok-broker", "same", http.StatusCreated)
	plain := a.submitAs("", "tok-broker", "same", http.StatusCreated)
	if first == other || first == plain || other == plain {
		t.Fatalf("one key, one run: %s %s %s", first, other, plain)
	}
	if again := a.submitAs("profile:alpha", "tok-broker", "same", http.StatusOK); again != first {
		t.Errorf("alpha's replay = %s, want %s", again, first)
	}
	if j, _ := a.st.GetJob(first); j.IdempotencyKey != "same" {
		t.Errorf("the key reads back as %q", j.IdempotencyKey)
	}
	// a key that spells another actor's scoped key is refused, never matched
	a.submitAs("", "tok-broker", "profile:alpha\x1fsame", http.StatusBadRequest)
}

func TestActor_ResubmitReachesOnlyTheActorsRuns(t *testing.T) {
	a := actorAPI(t)
	parent := &store.Job{RunID: "parent", AgentKey: "watcher", Priority: 50, State: store.StateRunning,
		CreatedAt: time.Now().UTC(), TaskDescription: "task", SubmittedBy: "broker", OnBehalfOf: "profile:alpha"}
	if err := a.st.CreateJob(parent); err != nil {
		t.Fatal(err)
	}
	if err := a.st.UpdateStateClass("parent", store.StateRunning, store.StateFailed, store.FailureCapacity); err != nil {
		t.Fatal(err)
	}
	_, unknown := a.as("profile:beta", http.MethodPost, "/jobs", "tok-broker", retryBody("nosuch", "r0", ""))
	for _, actor := range []string{"profile:beta", ""} {
		code, out := a.as(actor, http.MethodPost, "/jobs", "tok-broker", retryBody("parent", "r1", ""))
		want := strings.ReplaceAll(string(unknown), "nosuch", "parent")
		if code != http.StatusNotFound || string(out) != want {
			t.Errorf("resubmit for %q: %d %s, want %s", actor, code, out, want)
		}
	}
	code, out := a.as("profile:alpha", http.MethodPost, "/jobs", "tok-broker", retryBody("parent", "r1", ""))
	var r SubmitResponse
	_ = json.Unmarshal(out, &r)
	if code != http.StatusCreated {
		t.Fatalf("its actor's resubmit: %d %s", code, out)
	}
	if j, _ := a.st.GetJob(r.RunID); j.OnBehalfOf != "profile:alpha" {
		t.Errorf("the retry is for %q", j.OnBehalfOf)
	}
	// replayed by an admin that names no actor: found under the parent's
	code, out = a.as("", http.MethodPost, "/jobs", "tok-ops", retryBody("parent", "r1", ""))
	if code != http.StatusOK || !strings.Contains(string(out), r.RunID) {
		t.Errorf("admin replay: %d %s", code, out)
	}
}

// A run stored before the column has no actor: no actor reads it, its submitter and admin do.
func TestActor_RunsFromBeforeTheColumn(t *testing.T) {
	a := actorAPI(t)
	old := &store.Job{RunID: "old", AgentKey: "watcher", Priority: 50, State: store.StateQueued,
		CreatedAt: time.Now().UTC(), SubmittedBy: "broker", IdempotencyKey: "old-key"}
	if err := a.st.CreateJob(old); err != nil {
		t.Fatal(err)
	}
	if code, _ := a.as("profile:alpha", http.MethodGet, "/jobs/old", "tok-broker", nil); code != http.StatusNotFound {
		t.Errorf("an actor reads it: %d", code)
	}
	for _, token := range []string{"tok-broker", "tok-ops"} {
		if code, _ := a.as("", http.MethodGet, "/jobs/old", token, nil); code != http.StatusOK {
			t.Errorf("%s: %d", token, code)
		}
	}
	// the key sent before the upgrade, sent again with and without an actor, is that run
	for _, actor := range []string{"", "profile:alpha", "profile:beta"} {
		if got := a.submitAs(actor, "tok-broker", "old-key", http.StatusOK); got != "old" {
			t.Errorf("%q: its key replays %q", actor, got)
		}
	}
	// only its submitter's: another token's same key is a new run
	if got := a.submitAs("", "tok-plain", "old-key", http.StatusCreated); got == "old" {
		t.Error("another submitter's key found the old run")
	}
}

// The window of an upgrade: the new controller, the old handler (no actor), then the new handler
// sending the same key. One run, whichever handler sent it first and however often.
func TestActor_AKeyOfNoActorsRunAnswersTheSameSubmittersActors(t *testing.T) {
	for name, newAPI := range map[string]func(*testing.T) *testAPI{"auth on": actorAPI, "auth off": func(t *testing.T) *testAPI { return newAPI(t, nil) }} {
		a := newAPI(t)
		token := "tok-broker"
		if name == "auth off" {
			token = ""
		}
		first := a.submitAs("", token, "k", http.StatusCreated)
		for _, actor := range []string{"profile:alpha", "profile:beta", ""} {
			if got := a.submitAs(actor, token, "k", http.StatusOK); got != first {
				t.Errorf("%s: %q: the key replays %q, want %q", name, actor, got, first)
			}
		}
		// an actor's own run comes before the run for none
		own := a.submitAs("profile:alpha", token, "k2", http.StatusCreated)
		none := a.submitAs("", token, "k2", http.StatusCreated)
		if got := a.submitAs("profile:alpha", token, "k2", http.StatusOK); got != own || none == own {
			t.Errorf("%s: alpha replays %q, own %q, none %q", name, got, own, none)
		}
	}
}

// The retry of failed jobs runs under its own actor: a listed one resubmits any run of the
// token's, which keeps the parent's actor, and it can neither read nor cancel.
func TestActor_AResubmitActorRetriesAnyRunOfItsTokens(t *testing.T) {
	const retrier = "profile:workflow-agents"
	a := newAPI(t, func(c *Config) {
		body := "tokens:\n  - {caller: broker, sha256: " + digest("tok-broker") +
			", scopes: [jobs], names_actors: true, resubmit_actors: [" + retrier + "]}\n" +
			"  - {caller: other, sha256: " + digest("tok-other") + ", scopes: [jobs], names_actors: true}\n"
		auth, err := LoadAuthenticator(writeTokens(t, body, 0o600))
		if err != nil {
			t.Fatal(err)
		}
		c.Auth = auth
	})
	for id, actor := range map[string]string{"parent": "profile:alpha", "old": ""} {
		j := &store.Job{RunID: id, AgentKey: "watcher", Priority: 50, State: store.StateRunning,
			CreatedAt: time.Now().UTC(), TaskDescription: "task", SubmittedBy: "broker", OnBehalfOf: actor}
		if err := a.st.CreateJob(j); err != nil {
			t.Fatal(err)
		}
		if err := a.st.UpdateStateClass(id, store.StateRunning, store.StateFailed, store.FailureCapacity); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"parent", "old"} {
		if code, _ := a.as(retrier, http.MethodGet, "/jobs/"+id, "tok-broker", nil); code != http.StatusNotFound {
			t.Errorf("%s: it reads: %d", id, code)
		}
		if code, _ := a.as(retrier, http.MethodPost, "/jobs/"+id+"/cancel", "tok-broker", nil); code != http.StatusNotFound {
			t.Errorf("%s: it cancels: %d", id, code)
		}
		// neither another actor nor another token's same-named actor
		for actor, token := range map[string]string{"profile:beta": "tok-broker", retrier: "tok-other"} {
			if code, out := a.as(actor, http.MethodPost, "/jobs", token, retryBody(id, id, "")); code != http.StatusNotFound {
				t.Errorf("%s by %s/%s: %d %s", id, actor, token, code, out)
			}
		}
		code, out := a.as(retrier, http.MethodPost, "/jobs", "tok-broker", retryBody(id, id, ""))
		var r SubmitResponse
		_ = json.Unmarshal(out, &r)
		if code != http.StatusCreated {
			t.Fatalf("%s: resubmit: %d %s", id, code, out)
		}
		child, _ := a.st.GetJob(r.RunID)
		parent, _ := a.st.GetJob(id)
		if child.OnBehalfOf != parent.OnBehalfOf {
			t.Errorf("%s: the retry is for %q", id, child.OnBehalfOf)
		}
		code, out = a.as(retrier, http.MethodPost, "/jobs", "tok-broker", retryBody(id, id, ""))
		if code != http.StatusOK || !strings.Contains(string(out), r.RunID) {
			t.Errorf("%s: replay: %d %s", id, code, out)
		}
	}
}

func TestLoadAuthenticator_ResubmitActors(t *testing.T) {
	for name, extra := range map[string]string{
		"without names_actors": "resubmit_actors: [a]",
		"a comma":              `names_actors: true, resubmit_actors: ["a,b"]`,
		"empty":                `names_actors: true, resubmit_actors: [""]`,
	} {
		body := "tokens:\n  - {caller: b, sha256: " + digest("x") + ", scopes: [jobs], " + extra + "}\n"
		if _, err := LoadAuthenticator(writeTokens(t, body, 0o600)); err == nil || !strings.Contains(err.Error(), "resubmit_actors") {
			t.Errorf("%s loaded: %v", name, err)
		}
	}
}

// The broker's handler and the controller are updated apart. A handler from before actors sends
// no header; a controller from before them does not read it (here: the header taken off, and a
// tokens file without names_actors). Every pair accepts the submit.
func TestActor_EveryPairOfOldAndNewSubmits(t *testing.T) {
	for _, oldHandler := range []bool{false, true} {
		for _, oldController := range []bool{false, true} {
			a := newAPI(t, func(c *Config) {
				names := ", names_actors: true"
				if oldController {
					names = ""
				}
				body := "tokens:\n  - {caller: broker, sha256: " + digest("tok-broker") + ", scopes: [jobs]" + names + "}\n"
				auth, err := LoadAuthenticator(writeTokens(t, body, 0o600))
				if err != nil {
					t.Fatal(err)
				}
				c.Auth = auth
			})
			actor := "profile:alpha"
			if oldHandler || oldController {
				actor = ""
			}
			a.submitAs(actor, "tok-broker", "k", http.StatusCreated)
		}
	}
}

func TestActor_WithAuthOffTheActorIsRecorded(t *testing.T) {
	a := newAPI(t, nil)
	id := a.submitAs("profile:alpha", "", "k", http.StatusCreated)
	if code, _ := a.as("profile:beta", http.MethodGet, "/jobs/"+id, "", nil); code != http.StatusNotFound {
		t.Errorf("another actor: %d", code)
	}
	if !a.listed("", "")[id] || a.listed("profile:beta", "")[id] {
		t.Error("auth off: everything without an actor, the actor's own with one")
	}
}
