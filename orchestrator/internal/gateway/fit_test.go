// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// windows declares chat-a's two deployments' context windows (0: none declared).
func windows(a1, a2 int) func(map[string]any) {
	return func(cfg map[string]any) {
		for i, n := range []int{a1, a2} {
			if n != 0 {
				roleOf(cfg, "chat-a")["deployments"].([]any)[i].(map[string]any)["max_context_tokens"] = n
			}
		}
	}
}

func TestARequestIsNotSentToADeploymentItDoesNotFit(t *testing.T) {
	long := []any{map[string]any{"role": "user", "content": strings.Repeat("word ", 600)}} // about 1000 tokens
	for _, c := range []struct {
		name   string
		a1, a2 int
		extra  []any
		want   string // the deployment that serves
	}{
		{"a short request goes to the first", 200, 100000, nil, "chat-a-1"},
		{"a long prompt passes over it", 200, 100000, []any{"messages", long}, "chat-a-2"},
		{"so does a short prompt with a long answer asked for", 200, 100000, []any{"max_tokens", 500}, "chat-a-2"},
		{"and max_completion_tokens", 200, 100000, []any{"max_completion_tokens", 500}, "chat-a-2"},
		{"an undeclared window takes anything", 200, 0, []any{"messages", long}, "chat-a-2"},
		{"nothing declared changes nothing", 0, 0, []any{"messages", long}, "chat-a-1"},
		{"too long for all: the largest window is still asked", 100, 200, []any{"messages", long}, "chat-a-2"},
		{"too long for all, equal windows: in order", 200, 200, []any{"messages", long}, "chat-a-1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, windows(c.a1, c.a2))
			if r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", c.extra...)); r.status != 200 {
				t.Fatalf("%d %s", r.status, r.body)
			}
			if rec := f.records()[0]; rec["deployment"] != c.want || rec["fallbacks"] != 0.0 {
				t.Fatalf("record %v", rec)
			}
		})
	}
}

// The one that fits being down is an outage (502, retryable), never the small one's refusal.
func TestTheTooSmallDeploymentIsNotTheFailoverTarget(t *testing.T) {
	f := newFixture(t, windows(200, 100000), func(cfg map[string]any) { roleOf(cfg, "chat-a")["fallbacks"] = []any{} })
	f.up2.set(status(503))
	r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", "max_tokens", 500))
	if r.status != 502 || len(f.up1.calls()) != 0 {
		t.Fatalf("%d calls %d %s", r.status, len(f.up1.calls()), r.body)
	}
}

// The estimate that passes a deployment over runs high on purpose, so it must not cost a request
// the deployment could have served.
func TestADeploymentPassedOverIsStillTheLastResort(t *testing.T) {
	noFallbacks := func(cfg map[string]any) { roleOf(cfg, "chat-a")["fallbacks"] = []any{} }
	// about 3000 bytes: 1000 tokens at 3 bytes each, 750 at 4
	between := []any{"messages", []any{map[string]any{"role": "user", "content": strings.Repeat("word ", 580)}}}
	f := newFixture(t, windows(900, 100000), noFallbacks)
	f.up2.set(status(503))
	if r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", between...)); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if rec := f.records()[0]; rec["deployment"] != "chat-a-1" || len(f.up2.calls()) != 1 {
		t.Fatalf("record %v", rec)
	}
}

func TestARequestTheLargerDeploymentCannotTakeGoesToTheSmallerOne(t *testing.T) {
	f := newFixture(t, windows(200, 100000), func(cfg map[string]any) {
		roleOf(cfg, "chat-a")["fallbacks"] = []any{}
		d := roleOf(cfg, "chat-a")["deployments"].([]any)[1].(map[string]any)
		d["protocol"] = "anthropic"
	})
	// n > 1 has no Anthropic form
	r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", "n", 2, "max_tokens", 500))
	if r.status != 200 || len(f.up1.calls()) != 1 || len(f.up2.calls()) != 0 {
		t.Fatalf("%d calls %d %d %s", r.status, len(f.up1.calls()), len(f.up2.calls()), r.body)
	}
}

// Nothing else could be sent the request: the largest of the passed-over windows is asked first.
func TestPassedOverDeploymentsAreAskedLargestFirst(t *testing.T) {
	f := newFixture(t, func(cfg map[string]any) {
		roleOf(cfg, "chat-a")["fallbacks"] = []any{}
		ds := roleOf(cfg, "chat-a")["deployments"].([]any)
		third := map[string]any{}
		for k, v := range ds[1].(map[string]any) {
			third[k] = v
		}
		third["id"], third["protocol"], third["max_context_tokens"] = "chat-a-3", "anthropic", 100000
		ds[0].(map[string]any)["max_context_tokens"] = 100
		ds[1].(map[string]any)["max_context_tokens"] = 200
		roleOf(cfg, "chat-a")["deployments"] = append(ds, third)
	})
	r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", "n", 2, "max_tokens", 500))
	if r.status != 200 || len(f.up1.calls()) != 0 || len(f.up2.calls()) != 1 {
		t.Fatalf("%d calls %d %d %s", r.status, len(f.up1.calls()), len(f.up2.calls()), r.body)
	}
}

// restingFixture is chat-a with one deployment per window, all on the first upstream under their
// own model names, those named in resting already resting, and no fallback role.
func restingFixture(t *testing.T, names []string, windows []int, resting []string, edit ...func(d map[string]any)) *fixture {
	t.Helper()
	var cfg *Config
	f := newFixtureOpts(t, func(o *Options) { cfg = o.Config }, func(c map[string]any) {
		var ds []any
		first := roleOf(c, "chat-a")["deployments"].([]any)[0].(map[string]any)
		for i, name := range names {
			d := map[string]any{}
			for k, v := range first {
				d[k] = v
			}
			d["id"], d["model"], d["max_context_tokens"] = fmt.Sprintf("chat-a-%d", i+1), name, windows[i]
			for _, e := range edit {
				e(d)
			}
			ds = append(ds, d)
		}
		roleOf(c, "chat-a")["deployments"], roleOf(c, "chat-a")["fallbacks"] = ds, []any{}
	})
	for _, d := range cfg.Roles["chat-a"].Deployments {
		if slices.Contains(resting, d.Model) {
			d.restUntil.Store(f.clock.Now().Add(time.Hour).UnixNano())
		}
	}
	return f
}

func modelsAsked(u *upstream) (got []string) {
	for _, c := range u.calls() {
		m, _ := c.body["model"].(string)
		got = append(got, m)
	}
	return got
}

// about 3000 bytes: 1000 tokens at 3 bytes each, 750 at 4
func between() []any {
	return []any{"messages", []any{map[string]any{"role": "user", "content": strings.Repeat("word ", 580)}}}
}

// Fits, then fits but resting, then likely to fit, then likely but resting; the hopeless ones are
// not asked once the role was sent the request. The list order is the reverse on purpose.
func TestTheOrderOfRestingAndPassedOverDeployments(t *testing.T) {
	f := restingFixture(t,
		[]string{"hopeless", "hopeless-resting", "likely-resting", "likely", "fits-resting", "fits"},
		[]int{100, 200, 900, 900, 100000, 100000},
		[]string{"hopeless-resting", "likely-resting", "fits-resting"})
	f.up1.set(status(503))
	if r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", between()...)); r.status != 502 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	want := []string{"fits", "fits-resting", "likely", "likely-resting"}
	if got := modelsAsked(f.up1); !slices.Equal(got, want) {
		t.Fatalf("asked %v, want %v", got, want)
	}
}

// Nothing that fits can take the request (n > 1 has no Anthropic form), so nothing is sent before
// the hopeless ones: the largest window is asked, resting or not, and only it.
func TestAHopelessDeploymentThatRestsIsStillAskedByItsWindow(t *testing.T) {
	f := restingFixture(t, []string{"small", "bigger-resting", "no-form"}, []int{100, 200, 100000},
		[]string{"bigger-resting"}, func(d map[string]any) {
			if d["model"] == "no-form" {
				d["protocol"] = "anthropic"
			}
		})
	f.up1.set(status(503))
	f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", append(between(), "n", 2)...))
	if got := modelsAsked(f.up1); !slices.Equal(got, []string{"bigger-resting"}) {
		t.Fatalf("asked %v", got)
	}
}

func TestAnEmptyStreamMovesOnToADeploymentThatWasPassedOver(t *testing.T) {
	stream := func(f *fixture) reply {
		return f.do("POST", "/v1/chat/completions", agentKey,
			chatBody("chat-a", append(between(), "stream", true)...))
	}
	answer := openAIBackend("hello")
	emptyFromFits := func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		if body["model"] == "fits" {
			events(roleChunk)(w, r, body)
			return
		}
		answer(w, r, body)
	}
	t.Run("one it likely fits serves", func(t *testing.T) {
		f := restingFixture(t, []string{"likely", "fits"}, []int{900, 100000}, nil)
		f.up1.set(emptyFromFits)
		if r := stream(f); r.status != 200 || !strings.Contains(string(r.body), "hello") {
			t.Fatalf("%d %s", r.status, r.body)
		}
		if got := modelsAsked(f.up1); !slices.Equal(got, []string{"fits", "likely"}) {
			t.Fatalf("asked %v", got)
		}
	})
	t.Run("a hopeless one is not asked", func(t *testing.T) {
		f := restingFixture(t, []string{"hopeless", "fits"}, []int{100, 100000}, nil)
		f.up1.set(emptyFromFits)
		r := stream(f)
		if r.status != 502 {
			t.Fatalf("%d %s", r.status, r.body)
		}
		rec := f.records()[0]
		if why, _ := rec["upstream_error"].(string); !strings.Contains(why, "deployment chat-a-2: ") {
			t.Fatalf("record %v", rec)
		}
		if got := modelsAsked(f.up1); !slices.Equal(got, []string{"fits"}) {
			t.Fatalf("asked %v", got)
		}
	})
}

func TestANegativeContextWindowIsRefused(t *testing.T) {
	cfg := baseConfig("http://a.test", "http://b.test", "http://c.test", "https://d.test")
	windows(-1, 0)(cfg)
	if _, err := ParseConfig(mustJSON(cfg)); err == nil || !strings.Contains(err.Error(), "max_context_tokens") {
		t.Fatalf("%v", err)
	}
}
