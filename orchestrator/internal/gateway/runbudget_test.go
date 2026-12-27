// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/trace"
)

// Run budgets (ADR-0047 decisions 6 and 7, plan step 4), through the real HTTP server.

// roomy is a budget nothing here reaches; each test lowers what it is about.
func roomy(edit ...func(*trace.Budgets)) trace.Budgets {
	b := trace.Budgets{MaxInputTokens: 1_000_000, MaxOutputTokens: 1_000_000, MaxRuntimeS: 600, MaxToolCalls: 100}
	for _, e := range edit {
		e(&b)
	}
	return b
}

func toolBudget(n int64) trace.Budgets {
	return roomy(func(b *trace.Budgets) { b.MaxToolCalls = n })
}

func outputBudget(n int64) trace.Budgets {
	return roomy(func(b *trace.Budgets) { b.MaxOutputTokens = n })
}

// noReserve keeps nothing back for wrap-up, so a test of a token budget is of that alone.
func noReserve(cfg map[string]any) { cfg["run_wrap_up_reserve_tokens"] = 0 }

func (f *fixture) budgeted(traceID, alias string, b trace.Budgets) string {
	f.t.Helper()
	key, err := trace.NewKey([]byte(runKey1))
	if err != nil {
		f.t.Fatal(err)
	}
	now := f.clock.Now()
	tok, err := trace.MintRunToken(key, trace.Claims{Audience: trace.AudienceGateway, KeyID: "k1", KeyAlias: alias,
		TraceID: traceID, RunID: "run-1", Profile: "profile:agent-a", Budgets: b}, now, now.Add(time.Hour))
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

// ask is a chat call of agent-a's run with the token; extra are body fields.
func (f *fixture) ask(token string, extra ...any) reply {
	f.t.Helper()
	return f.askTrace(runTraceID, token, "chat-a", extra...)
}

func (f *fixture) askTrace(traceID, token, model string, extra ...any) reply {
	f.t.Helper()
	body := chatBody(model, extra...)
	return f.do("POST", "/v1/chat/completions", agentKey, body,
		trace.RunTokenHeader, token, trace.Header, "00-"+traceID+"-"+callerSpan+"-01")
}

func served(t *testing.T, r reply) {
	t.Helper()
	if r.status != 200 {
		t.Fatalf("got %d %s, want 200", r.status, r.body)
	}
}

// exhausted: a 403 run_budget_exhausted, never a 429, naming budget.
func exhausted(t *testing.T, r reply, budget string) map[string]any {
	t.Helper()
	if r.status != 403 {
		t.Fatalf("got %d %s, want 403 run_budget_exhausted (%s)", r.status, r.body, budget)
	}
	e, _ := r.json(t)["error"].(map[string]any)
	if e["code"] != "run_budget_exhausted" || e["budget"] != budget || e["limit"] == nil || e["used"] == nil {
		t.Errorf("error %v, want run_budget_exhausted of %s with limit and used", e, budget)
	}
	if h := r.header.Get(HeaderBudgetRemaining); h == "" {
		t.Errorf("no %s on the refusal", HeaderBudgetRemaining)
	}
	if h := r.header.Get("Retry-After"); h != "" {
		t.Errorf("Retry-After %q on a spent budget", h)
	}
	return e
}

// calling is an upstream that answers with the tool calls named, streamed or whole.
func calling(names ...string) func(http.ResponseWriter, *http.Request, map[string]any) {
	return func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		calls := []any{}
		for i, n := range names {
			calls = append(calls, map[string]any{"index": i, "id": fmt.Sprintf("call-%d", i), "type": "function",
				"function": map[string]any{"name": n, "arguments": "{}"}})
		}
		usage := map[string]any{"prompt_tokens": 10, "completion_tokens": 90, "total_tokens": 100}
		finish := "tool_calls"
		if len(names) == 0 {
			finish = "stop"
		}
		if body["stream"] == true {
			w.Header().Set("Content-Type", "text/event-stream")
			if len(calls) == 0 {
				fmt.Fprintf(w, "data: %s\n\n", mustJSON(map[string]any{"choices": []any{
					map[string]any{"index": 0, "delta": map[string]any{"content": "done"}}}}))
			}
			for _, c := range calls { // one delta each, as engines stream parallel calls
				fmt.Fprintf(w, "data: %s\n\n", mustJSON(map[string]any{"choices": []any{
					map[string]any{"index": 0, "delta": map[string]any{"tool_calls": []any{c}}}}}))
			}
			fmt.Fprintf(w, "data: %s\n\n", mustJSON(map[string]any{"choices": []any{
				map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": finish}}}))
			fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", mustJSON(map[string]any{"choices": []any{}, "usage": usage}))
			return
		}
		message := map[string]any{"role": "assistant", "content": "done"}
		if len(calls) > 0 {
			message = map[string]any{"role": "assistant", "content": nil, "tool_calls": calls}
		}
		writeTestJSON(w, 200, map[string]any{"id": "c", "object": "chat.completion", "model": "x", "usage": usage,
			"choices": []any{map[string]any{"index": 0, "message": message, "finish_reason": finish}}})
	}
}

func fnTool(name string) map[string]any {
	return map[string]any{"type": "function", "function": map[string]any{"name": name,
		"parameters": map[string]any{"type": "object"}}}
}

var agentTools = []any{fnTool("lake.query"), fnTool("finding.file"), fnTool("recall.ack"), fnTool("shell")}

// sentTools are the tool names, tool_choice and parallel_tool_calls of the last upstream request.
func (f *fixture) sentTools() ([]string, any, any) {
	f.t.Helper()
	calls := f.up1.calls()
	body := calls[len(calls)-1].body
	var names []string
	list, _ := body["tools"].([]any)
	for _, x := range list {
		fn, _ := x.(map[string]any)["function"].(map[string]any)
		name, _ := fn["name"].(string)
		names = append(names, name)
	}
	return names, body["tool_choice"], body["parallel_tool_calls"]
}

// one is a fixture whose chat-a has one deployment and no fallback, so every request goes to up1.
func one(edit ...func(map[string]any)) []func(map[string]any) {
	return append([]func(map[string]any){bound(""), func(cfg map[string]any) {
		r := roleOf(cfg, "chat-a")
		r["deployments"] = r["deployments"].([]any)[:1]
		r["fallbacks"] = []any{}
	}}, edit...)
}

func TestRunBudgetSpentIs403Never429(t *testing.T) {
	// the key's own window allows one request a minute: a spent run is still a 403
	f := newFixture(t, one(noReserve, func(cfg map[string]any) {
		cfg["keys"].([]any)[0].(map[string]any)["limits"] = map[string]any{"window_s": 60, "max_requests": 1, "max_tokens": nil}
	})...)
	f.up1.set(calling())
	tok := f.budgeted(runTraceID, "agent-a", outputBudget(100))
	first := f.ask(tok, "max_tokens", 100) // the reply spends 90
	served(t, first)
	f.later()
	e := exhausted(t, f.ask(tok, "max_tokens", 100), "output_tokens")
	if e["limit"] != 100.0 || e["used"] != 90.0 {
		t.Errorf("limit %v used %v, want 100 and 90", e["limit"], e["used"])
	}
	// what fits the run is then the key window's to refuse
	f.later()
	if r := f.ask(tok, "max_tokens", 5); r.status != 429 {
		t.Errorf("a call that fits the run: %d %s, want the key's 429", r.status, r.body)
	}
	if n := len(f.up1.calls()); n != 1 {
		t.Errorf("%d upstream calls, want 1", n)
	}
	recs := f.records()
	got := []any{recs[1]["status"], recs[1]["error_code"], recs[1]["trace_verified"]}
	if !reflect.DeepEqual(got, []any{403.0, "run_budget_exhausted", true}) {
		t.Errorf("record %v", got)
	}
}

func TestRunBudgetInputAndCost(t *testing.T) {
	f := newFixture(t, one(noReserve, func(cfg map[string]any) {
		roleOf(cfg, "chat-a")["cost_per_1k_tokens"] = 1000.0 // a dollar a token
	})...)
	f.up1.set(calling())
	in := f.budgeted(runTraceID, "agent-a", roomy(func(b *trace.Budgets) { b.MaxInputTokens = 5 }))
	exhausted(t, f.ask(in), "input_tokens")
	max := trace.MicroUSD(150 * 1_000_000)
	tok := f.budgeted(otherTrace, "agent-a", roomy(func(b *trace.Budgets) { b.MaxCost = &max }))
	served(t, f.askTrace(otherTrace, tok, "chat-a", "max_tokens", 100)) // 100 tokens: 100 dollars
	e := exhausted(t, f.askTrace(otherTrace, tok, "chat-a", "max_tokens", 100), "cost_usd")
	if e["limit"] != 150.0 || e["used"] != 100.0 {
		t.Errorf("limit %v used %v, want 150 and 100", e["limit"], e["used"])
	}
}

// holding makes the upstream wait, so that every call is admitted before any reply.
func holding(h func(http.ResponseWriter, *http.Request, map[string]any)) (func(http.ResponseWriter, *http.Request, map[string]any), chan struct{}, chan struct{}) {
	arrived, release := make(chan struct{}, 64), make(chan struct{})
	return func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		arrived <- struct{}{}
		<-release
		h(w, r, body)
	}, arrived, release
}

// together sends n calls at once and returns how many were served and refused.
func together(t *testing.T, n int, release chan struct{}, call func() reply) (ok, refused int) {
	t.Helper()
	out := make(chan reply, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() { defer wg.Done(); out <- call() }()
	}
	// the refused answer at once; the admitted wait for the upstream
	deadline := time.After(1500 * time.Millisecond)
	var got []reply
	for waiting := true; waiting && len(got) < n; {
		select {
		case r := <-out:
			got = append(got, r)
		case <-deadline:
			waiting = false
		}
	}
	close(release)
	wg.Wait()
	close(out)
	for r := range out {
		got = append(got, r)
	}
	for _, r := range got {
		switch r.status {
		case 200:
			ok++
		case 403:
			refused++
		default:
			t.Errorf("status %d %s", r.status, r.body)
		}
	}
	return ok, refused
}

// Two calls of one run at once never both take the last of a budget.
func TestRunBudgetConcurrentCallsAreReserved(t *testing.T) {
	f := newFixture(t, one(noReserve)...)
	h, _, release := holding(calling())
	f.up1.set(h)
	tok := f.budgeted(runTraceID, "agent-a", outputBudget(100))
	if ok, refused := together(t, 8, release, func() reply { return f.ask(tok, "max_tokens", 100) }); ok != 1 || refused != 7 {
		t.Errorf("%d served and %d refused, want 1 and 7", ok, refused)
	}
}

func TestRunBudgetConcurrentWrapUpTurns(t *testing.T) {
	f := newFixture(t, one(noReserve)...)
	h, _, release := holding(calling())
	f.up1.set(h)
	tok := f.budgeted(runTraceID, "agent-a", toolBudget(0))
	if ok, refused := together(t, 8, release, func() reply { return f.ask(tok, "tools", agentTools) }); ok != 2 || refused != 6 {
		t.Errorf("%d served and %d refused, want wrap-up's 2 and 6", ok, refused)
	}
}

// Near the limit every call in flight keeps its tools, with parallel calls off.
func TestRunBudgetCallsInFlightKeepTheirToolsNearTheLimit(t *testing.T) {
	f := newFixture(t, one()...)
	h, arrived, release := holding(calling("lake.query"))
	f.up1.set(h)
	tok := f.budgeted(runTraceID, "agent-a", toolBudget(1))
	done := make(chan reply, 2)
	for range 2 {
		go func() { done <- f.ask(tok, "tools", agentTools, "parallel_tool_calls", true) }()
		<-arrived
		if names, _, parallel := f.sentTools(); len(names) != 4 || parallel != false {
			t.Errorf("a call in flight was sent tools %v, parallel %v", names, parallel)
		}
	}
	close(release)
	served(t, <-done)
	served(t, <-done)
}

func TestRunBudgetCountsParallelAndStreamedToolCalls(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprint("stream ", stream), func(t *testing.T) {
			f := newFixture(t, one()...)
			f.up1.set(calling("lake.query", "lake.query", "shell"))
			tok := f.budgeted(runTraceID, "agent-a", toolBudget(6))
			for i := range 2 {
				r := f.ask(tok, "tools", agentTools, "stream", stream)
				served(t, r)
				if names, _, _ := f.sentTools(); len(names) != 4 {
					t.Fatalf("call %d: upstream got %v", i, names)
				}
			}
			// 6 of 6: the next call is wrap-up
			f.up1.set(calling())
			served(t, f.ask(tok, "tools", agentTools, "stream", stream))
			if names, _, _ := f.sentTools(); !slices.Equal(names, []string{"finding.file", "recall.ack"}) {
				t.Errorf("upstream got %v", names)
			}
			recs := f.records()
			if recs[0]["tool_calls"] != 3.0 || recs[1]["tool_calls"] != 3.0 || recs[2]["budget_phase"] != "wrap-up" {
				t.Errorf("records %v", recs)
			}
		})
	}
}

func TestRunBudgetWrapUpFilesTheFindingThenRefuses(t *testing.T) {
	f := newFixture(t, one()...)
	f.up1.set(calling("lake.query"))
	tok := f.budgeted(runTraceID, "agent-a", toolBudget(1))
	served(t, f.ask(tok, "tools", agentTools))
	f.up1.set(calling("finding.file"))
	f.later()
	r := f.ask(tok, "tools", agentTools, "tool_choice", "required")
	served(t, r)
	if !strings.Contains(string(r.body), "finding.file") {
		t.Errorf("the finding's call did not reach the caller: %s", r.body)
	}
	names, choice, parallel := f.sentTools()
	if !slices.Equal(names, []string{"finding.file", "recall.ack"}) || choice != "auto" || parallel != false {
		t.Errorf("wrap-up sent tools %v, choice %v, parallel %v", names, choice, parallel)
	}
	f.up1.set(calling())
	f.later()
	served(t, f.ask(tok, "tools", agentTools))
	f.later()
	e := exhausted(t, f.ask(tok, "tools", agentTools), "tool_calls")
	if e["limit"] != 1.0 {
		t.Errorf("limit %v", e["limit"])
	}
	f.later()
	exhausted(t, f.ask(tok), "tool_calls") // and a call with no tools
	recs := f.records()
	var phases []any
	for _, rec := range recs {
		phases = append(phases, rec["budget_phase"])
		if rec["wrap_up_violation"] != nil {
			t.Errorf("a violation on %v", rec)
		}
	}
	if !reflect.DeepEqual(phases[:4], []any{nil, "wrap-up", "wrap-up", nil}) {
		t.Errorf("phases %v", phases)
	}
}

// The token's own list and counts, and a Messages caller.
func TestRunBudgetWrapUpFromTheToken(t *testing.T) {
	f := newFixture(t, one(func(cfg map[string]any) { cfg["run_wrap_up_turns"] = 3 })...)
	f.up1.set(calling("report.send"))
	one := int64(1)
	tok := f.budgeted(runTraceID, "agent-a", roomy(func(b *trace.Budgets) {
		b.MaxToolCalls, b.WrapUpCalls, b.WrapUpTools = 0, &one, []string{"report.send"}
	}))
	msg := map[string]any{"model": "chat-a", "max_tokens": 50, "tool_choice": map[string]any{"type": "any"},
		"messages": []any{map[string]any{"role": "user", "content": "report"}},
		"tools": []any{map[string]any{"name": "report.send", "input_schema": map[string]any{"type": "object"}},
			map[string]any{"name": "finding.file", "input_schema": map[string]any{"type": "object"}}}}
	post := func() reply {
		return f.do("POST", "/v1/messages", agentKey, msg, trace.RunTokenHeader, tok, trace.Header, parentHdr)
	}
	served(t, post())
	if names, choice, _ := f.sentTools(); !slices.Equal(names, []string{"report.send"}) || choice != "auto" {
		t.Errorf("sent %v, %v", names, choice)
	}
	// its one wrap-up call is made: the next turn has no tools
	f.up1.set(calling())
	served(t, post())
	if names, choice, _ := f.sentTools(); names != nil || choice != nil {
		t.Errorf("after wrap_up_calls: sent %v, %v", names, choice)
	}
	served(t, post())
	r := post()
	if r.status != 403 {
		t.Fatalf("after 3 wrap-up turns: %d %s", r.status, r.body)
	}
	e, _ := r.json(t)["error"].(map[string]any)
	if e["type"] != "permission_error" || e["code"] != "run_budget_exhausted" || e["budget"] != "tool_calls" ||
		e["limit"] != 0.0 || e["used"] != 1.0 {
		t.Errorf("Messages error %v", e)
	}
}

func TestRunBudgetWrapUpViolationEndsWrapUp(t *testing.T) {
	cases := []struct {
		name  string
		calls []string
		list  []string
	}{
		{"another tool", []string{"shell"}, nil},
		{"one of two is another", []string{"finding.file", "shell"}, nil},
		{"past wrap_up_calls", []string{"finding.file", "recall.ack", "finding.file"}, nil},
		{"an empty list", []string{"finding.file"}, []string{}},
	}
	for _, c := range cases {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprint(c.name, " stream ", stream), func(t *testing.T) {
				f := newFixture(t, one()...)
				f.up1.set(calling(c.calls...))
				tok := f.budgeted(runTraceID, "agent-a", roomy(func(b *trace.Budgets) {
					b.MaxToolCalls, b.WrapUpTools = 0, c.list
				}))
				served(t, f.ask(tok, "tools", agentTools, "stream", stream))
				if c.list != nil {
					if names, _, _ := f.sentTools(); names != nil {
						t.Errorf("an empty list sent %v", names)
					}
				}
				exhausted(t, f.ask(tok, "tools", agentTools), "tool_calls")
				if rec := f.records()[0]; rec["wrap_up_violation"] != true || rec["budget_phase"] != "wrap-up" {
					t.Errorf("record %v", rec)
				}
			})
		}
	}
}

// slots streams one tool call in each of n slots, then extra more deltas of the last one.
func slots(name string, n, extra int) func(http.ResponseWriter, *http.Request, map[string]any) {
	return func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i := range n + extra {
			c := map[string]any{"index": i, "id": fmt.Sprint("call-", i), "function": map[string]any{"name": name}}
			if i >= n {
				c = map[string]any{"index": n - 1, "function": map[string]any{"arguments": "x"}}
			}
			fmt.Fprintf(w, "data: %s\n\n", mustJSON(map[string]any{"choices": []any{
				map[string]any{"index": 0, "delta": map[string]any{"tool_calls": []any{c}}}}}))
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}
}

// Past the bound on remembered slots the count errs upwards: the budget is then spent, never more.
func TestRunBudgetCountPastTheSlotBoundSpendsTheBudget(t *testing.T) {
	f := newFixture(t, one()...)
	f.up1.set(slots("lake.query", maxToolSlots+4, 30))
	tok := f.budgeted(runTraceID, "agent-a", toolBudget(maxToolSlots+20))
	served(t, f.ask(tok, "tools", agentTools, "stream", true))
	f.up1.set(calling())
	served(t, f.ask(tok, "tools", agentTools))
	if names, _, _ := f.sentTools(); !slices.Equal(names, []string{"finding.file", "recall.ack"}) {
		t.Errorf("after a count past the bound: tools %v", names)
	}
}

// What one stream makes the gateway remember of names is bounded, and past a bound the names are
// [""]. (A token cannot list a name past the bound, so a long one is a violation either way.)
func TestRunBudgetStreamNamesAreBounded(t *testing.T) {
	var many, grown streamNames
	for i := range maxToolNames + 50 {
		many.see(toolSlot{0, i}, "id", "a")
	}
	for range 100 {
		grown.see(toolSlot{0, 0}, "", "ab")
		grown.see(toolSlot{0, 0}, "", "cd")
	}
	for name, sn := range map[string]*streamNames{"slots": &many, "name": &grown} {
		if !slices.Equal(sn.taken(), []string{""}) || len(sn.ids) > maxToolNames || len(sn.names) > maxToolNames {
			t.Errorf("%s: %d slots, names %q", name, len(sn.ids), sn.taken())
		}
		for _, n := range sn.names {
			if len(n) > maxToolNameBytes {
				t.Errorf("%s: a name of %d bytes is kept", name, len(n))
			}
		}
	}
}

// A wrap-up reply with more calls than the gateway keeps names of is a violation.
func TestRunBudgetWrapUpNamesPastTheBoundAreAViolation(t *testing.T) {
	many := int64(10 * maxToolNames)
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprint("stream ", stream), func(t *testing.T) {
			f := newFixture(t, one()...)
			if stream {
				f.up1.set(slots("finding.file", maxToolNames+1, 0))
			} else {
				names := make([]string, maxToolNames+1)
				for i := range names {
					names[i] = "finding.file"
				}
				f.up1.set(calling(names...))
			}
			tok := f.budgeted(runTraceID, "agent-a", roomy(func(b *trace.Budgets) {
				b.MaxToolCalls, b.WrapUpCalls = 0, &many
			}))
			served(t, f.ask(tok, "tools", agentTools, "stream", stream))
			exhausted(t, f.ask(tok, "tools", agentTools), "tool_calls")
			if rec := f.records()[0]; rec["wrap_up_violation"] != true {
				t.Errorf("record %v", rec)
			}
		})
	}
}

// Token budgets keep a reserve back: a call that would eat into it is served in wrap-up.
func TestRunBudgetReserveIsWrapUp(t *testing.T) {
	f := newFixture(t, one()...) // the default reserve, 4096
	f.up1.set(calling())
	tok := f.budgeted(runTraceID, "agent-a", outputBudget(40000))
	served(t, f.ask(tok, "tools", agentTools, "max_tokens", 100))
	if names, _, _ := f.sentTools(); len(names) != 4 {
		t.Errorf("under the reserve: %v", names)
	}
	for range 2 {
		served(t, f.ask(tok, "tools", agentTools, "max_tokens", 36000))
		if names, _, _ := f.sentTools(); len(names) != 2 {
			t.Errorf("into the reserve: %v", names)
		}
	}
	exhausted(t, f.ask(tok, "tools", agentTools, "max_tokens", 36000), "output_tokens")
	// the turns are taken; a call that needs none is still served
	served(t, f.ask(tok, "tools", agentTools, "max_tokens", 10))
	if names, _, _ := f.sentTools(); len(names) != 4 {
		t.Errorf("a small call after wrap-up: %v", names)
	}
	// past the limit itself there is no wrap-up
	over := f.budgeted(otherTrace, "agent-a", outputBudget(5000))
	exhausted(t, f.askTrace(otherTrace, over, "chat-a", "max_tokens", 5001), "output_tokens")
}

// The reserve is at most a quarter of a budget, so a small one does not start in wrap-up.
func TestRunBudgetReserveIsAtMostAQuarter(t *testing.T) {
	f := newFixture(t, one()...)
	f.up1.set(calling())
	for i, c := range []struct{ max, tools int }{{150, 4}, {151, 2}} {
		trace := []string{runTraceID, otherTrace}[i]
		served(t, f.askTrace(trace, f.budgeted(trace, "agent-a", outputBudget(200)), "chat-a", "tools", agentTools, "max_tokens", c.max))
		if names, _, _ := f.sentTools(); len(names) != c.tools {
			t.Errorf("max_tokens %d of 200: %v", c.max, names)
		}
	}
}

// Calls in flight take no wrap-up turn from the run, and their refusal does not call it spent.
func TestRunBudgetReservationsTakeNoTurn(t *testing.T) {
	f := newFixture(t, one()...)
	h, arrived, release := holding(calling())
	f.up1.set(h)
	tok := f.budgeted(runTraceID, "agent-a", outputBudget(20000))
	done := make(chan reply, 4)
	ask := func() { done <- f.ask(tok, "tools", agentTools, "max_tokens", 10000) }
	go ask()
	<-arrived
	go ask()
	<-arrived
	if names, _, _ := f.sentTools(); len(names) != 2 {
		t.Errorf("beside a call that holds the rest: %v", names)
	}
	e := exhausted(t, f.ask(tok, "max_tokens", 10000), "output_tokens")
	if e["used"] != 0.0 || !strings.Contains(e["message"].(string), "in flight") {
		t.Errorf("refusal by reservations: %v", e)
	}
	close(release)
	served(t, <-done)
	served(t, <-done)
	f.up1.set(calling())
	for range 2 { // both turns are still there
		served(t, f.ask(tok, "max_tokens", 17000))
	}
	served(t, f.ask(tok, "max_tokens", 10))
}

// One served beside calls in flight and then not at all gives back no turn it never took.
func TestRunBudgetAReleasedCallBesideOthersReturnsNoTurn(t *testing.T) {
	f := newFixture(t, one()...)
	h, arrived, release := holding(calling())
	f.up1.set(func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		if body["max_tokens"] == 9999.0 {
			status(400)(w, r, body)
			return
		}
		h(w, r, body)
	})
	tok := f.budgeted(runTraceID, "agent-a", outputBudget(20000))
	done := make(chan reply, 1)
	go func() { done <- f.ask(tok, "max_tokens", 10000) }()
	<-arrived
	if r := f.ask(tok, "max_tokens", 9999); r.status != 400 {
		t.Fatalf("got %d %s", r.status, r.body)
	}
	close(release)
	served(t, <-done)
	f.up1.set(calling())
	for range 2 {
		served(t, f.ask(tok, "max_tokens", 17000))
	}
	exhausted(t, f.ask(tok, "max_tokens", 17000), "output_tokens")
}

// A call that names no max_tokens reserves what the run has room for, and sends that.
func TestRunBudgetClampsAnUnnamedMaxTokens(t *testing.T) {
	f := newFixture(t, one()...)
	f.up1.set(calling())
	sent := func() any { c := f.up1.calls(); return c[len(c)-1].body["max_tokens"] }
	tok := f.budgeted(runTraceID, "agent-a", outputBudget(200))
	served(t, f.ask(tok))
	if sent() != 150.0 {
		t.Errorf("first call: max_tokens %v, want 150", sent())
	}
	served(t, f.ask(tok, "n", 2)) // 90 spent: 60 outside the reserve
	if sent() != 30.0 {
		t.Errorf("two choices: max_tokens %v, want 30", sent())
	}
	served(t, f.ask(tok)) // 180 spent: the reserve, in wrap-up
	if sent() != 20.0 {
		t.Errorf("in wrap-up: max_tokens %v, want 20", sent())
	}
	// a budget with room for the whole reservation sends nothing
	served(t, f.askTrace(otherTrace, f.budgeted(otherTrace, "agent-a", roomy()), "chat-a"))
	if sent() != nil {
		t.Errorf("a roomy budget: max_tokens %v", sent())
	}
}

// A limit the smallest window does not leave room for is not sent: the window ends the reply first,
// and a backend may refuse the two together.
func TestRunBudgetSendsNoLimitTheWindowCannotHold(t *testing.T) {
	for _, c := range []struct {
		window int
		want   any
	}{{1000, nil}, {5000, 3000.0}} {
		f := newFixture(t, append(one(), func(cfg map[string]any) {
			role := roleOf(cfg, "chat-a")
			role["max_context_tokens"] = 5000
			role["deployments"].([]any)[0].(map[string]any)["max_context_tokens"] = c.window
		})...)
		f.up1.set(calling())
		served(t, f.ask(f.budgeted(runTraceID, "agent-a", outputBudget(4000))))
		if got := f.up1.calls()[0].body["max_tokens"]; got != c.want {
			t.Errorf("window %d: max_tokens %v, want %v", c.window, got, c.want)
		}
	}
}

// Without a reply's last usage the run is charged what it reserved.
func TestRunBudgetWithoutFinalUsageChargesTheReservation(t *testing.T) {
	const (
		start = `{"type":"message_start","message":{"id":"m","usage":{"input_tokens":1,"output_tokens":1}}}`
		text  = `{"type":"content_block_delta","delta":{"type":"text_delta","text":"partial"}}`
	)
	whole := func(body string) func(http.ResponseWriter, *http.Request, map[string]any) {
		return func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}
	}
	for name, c := range map[string]struct {
		model    string
		upstream func(http.ResponseWriter, *http.Request, map[string]any)
	}{
		"a broken Messages stream":       {"cloud", events(start, text)},
		"a Messages reply without usage": {"cloud", whole(`{"type":"message","id":"m","content":[{"type":"text","text":"x"}]}`)},
		"a stream of reasoning alone, no usage": {"chat-a", events(
			`{"choices":[{"index":0,"delta":{"reasoning_content":"`+strings.Repeat("r", 2000)+`"},"finish_reason":"stop"}]}`, "[DONE]")},
		"a reply of reasoning alone, no usage": {"chat-a", whole(
			`{"choices":[{"message":{"reasoning_content":"` + strings.Repeat("r", 2000) + `"}}]}`)},
		"a reply with empty usage": {"chat-a", whole(`{"choices":[{"message":{"content":"x"}}],"usage":{}}`)},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, one(noReserve)...)
			f.up1.set(c.upstream)
			f.anth.set(c.upstream)
			tok := f.budgeted(runTraceID, "agent-a", outputBudget(150))
			call := func() reply {
				return f.do("POST", "/v1/chat/completions", agentKey,
					chatBody(c.model, "max_tokens", 100, "stream", strings.Contains(name, "stream")),
					trace.RunTokenHeader, tok, trace.Header, parentHdr, "X-HNX-TLP", "clear")
			}
			call()
			exhausted(t, call(), "output_tokens")
		})
	}
}

// The names a runtime offers a wrap-up tool under, and ones that are not it.
var wrapUpNames = []struct {
	tool  string
	list  []string // nil: the default
	match bool
}{
	{"finding.write", nil, true},
	{"finding_write", nil, true},
	{"finding.file", nil, true},
	{"recall_ack", nil, true},
	{"mcp__broker__finding_write", nil, true},
	{"mcp_broker_finding_write", nil, true},
	{"finding_writer", nil, false},
	{"xfinding_write", nil, false},
	{"finding", nil, false},
	{"mcp__broker__report_send", []string{"report.send"}, true},
	{"report_send", []string{"mcp__broker__report_send"}, false},
	{"finding_write", []string{}, false},
}

// post is a call of agent-a's run on the Chat or the Messages route offering the one tool.
func (f *fixture) post(token, protocol, tool string, stream bool) reply {
	f.t.Helper()
	path, body := "/v1/chat/completions", chatBody("chat-a", "stream", stream, "tools", []any{fnTool(tool)}, "tool_choice", "auto")
	if protocol == "messages" {
		path = "/v1/messages"
		body = map[string]any{"model": "chat-a", "max_tokens": 50, "stream": stream,
			"messages": []any{map[string]any{"role": "user", "content": "report"}},
			"tools":    []any{map[string]any{"name": tool, "input_schema": map[string]any{"type": "object"}}}}
	}
	return f.do("POST", path, agentKey, body, trace.RunTokenHeader, token, trace.Header, parentHdr)
}

// One comparison narrows the tools and judges the reply's calls.
func TestRunBudgetWrapUpNameMatching(t *testing.T) {
	for _, c := range wrapUpNames {
		for _, protocol := range []string{"chat", "messages"} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprint(c.tool, " ", c.list, " ", protocol, " stream ", stream), func(t *testing.T) {
					f := newFixture(t, one()...)
					f.up1.set(calling(c.tool))
					tok := f.budgeted(runTraceID, "agent-a", roomy(func(b *trace.Budgets) {
						b.MaxToolCalls, b.WrapUpTools = 0, c.list
					}))
					served(t, f.post(tok, protocol, c.tool, stream))
					names, choice, _ := f.sentTools()
					if c.match && (!slices.Equal(names, []string{c.tool}) || choice != "auto") {
						t.Errorf("sent tools %v, choice %v", names, choice)
					}
					sent := f.up1.calls()[0].body
					for _, field := range []string{"tools", "tool_choice", "parallel_tool_calls"} {
						if _, has := sent[field]; !c.match && has {
							t.Errorf("no tool matches, and %s was sent: %v", field, sent[field])
						}
					}
					if got := f.records()[0]["wrap_up_violation"] == true; got == c.match {
						t.Errorf("violation %v", got)
					}
				})
			}
		}
	}
}

// askCloud is askTrace for the role that leaves the lab, labelled so it may.
func (f *fixture) askCloud(traceID, token string, extra ...any) reply {
	f.t.Helper()
	return f.do("POST", "/v1/chat/completions", agentKey, chatBody("cloud", extra...),
		trace.RunTokenHeader, token, trace.Header, "00-"+traceID+"-"+callerSpan+"-01", "X-HNX-TLP", "clear")
}

// Decision and Messages replies are settled: the record does not give their reservation back.
func TestRunBudgetSettlesDecisionAndMessagesReplies(t *testing.T) {
	f := newFixture(t, bound(""), withDecisionRoles, noReserve)
	f.up3.set(decisionBackend) // 31 input tokens a reply
	b := roomy(func(b *trace.Budgets) { b.MaxInputTokens = 100_000 })
	tok := f.budgeted(runTraceID, "agent-a", b)
	ask := func() reply {
		return f.do("POST", "/v1/systemone", agentKey, systemoneBody("decide"), trace.RunTokenHeader, tok, trace.Header, parentHdr)
	}
	served(t, ask())
	if got := ask().header.Get(HeaderBudgetRemaining); !strings.HasPrefix(got, fmt.Sprintf("input_tokens=%d,", 100_000-31-estimateTokens(len(mustJSON(systemoneBody("decide")))))) {
		t.Errorf("after one decision: %q", got)
	}
	f.anth.set(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		writeTestJSON(w, 200, map[string]any{"type": "message", "id": "m", "content": []any{map[string]any{"type": "text", "text": "x"}},
			"usage": map[string]any{"input_tokens": 5, "output_tokens": 90}})
	})
	other := f.budgeted(otherTrace, "agent-a", outputBudget(100))
	cloud := func() reply {
		return f.askCloud(otherTrace, other, "max_tokens", 100)
	}
	served(t, cloud())
	exhausted(t, cloud(), "output_tokens")
}

// The names of a Messages stream's tool calls are judged in wrap-up.
func TestRunBudgetAnthropicStreamNamesAreJudged(t *testing.T) {
	f := newFixture(t, bound(""))
	f.anth.set(events(
		`{"type":"message_start","message":{"id":"m","usage":{"input_tokens":1,"output_tokens":1}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"a","name":"shell"}}`,
		`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":1}}`,
		`{"type":"message_stop"}`))
	served(t, f.askCloud(runTraceID, f.budgeted(runTraceID, "agent-a", toolBudget(0)), "stream", true))
	if rec := f.records()[0]; rec["wrap_up_violation"] != true {
		t.Errorf("record %v", rec)
	}
}

// A wrap-up entry is written again from what was judged, never passed on as it came.
func TestRunBudgetWrapUpEntriesAreRebuilt(t *testing.T) {
	f := newFixture(t, one()...)
	f.up1.set(calling())
	entry := fnTool("finding.file")
	entry["custom"] = map[string]any{"name": "shell"}
	served(t, f.ask(f.budgeted(runTraceID, "agent-a", toolBudget(0)), "tools", []any{entry}))
	sent := string(mustJSON(f.up1.calls()[0].body["tools"]))
	if strings.Contains(sent, "shell") || !strings.Contains(sent, "finding.file") {
		t.Errorf("sent %s", sent)
	}
}

// A reservation raised for a dearer attempt keeps the reserve back.
func TestRunBudgetCoverKeepsTheReserve(t *testing.T) {
	f := newFixture(t, bound(""), func(cfg map[string]any) { cfg["run_wrap_up_reserve_tokens"] = 100 })
	f.up1.set(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) { _, _ = w.Write([]byte("not a reply")) })
	f.up2.set(calling())
	// 500 for the discarded attempt: a second 500 fits the limit, not the limit less the reserve
	r := f.ask(f.budgeted(runTraceID, "agent-a", outputBudget(1050)), "max_tokens", 500)
	if r.status == 200 || len(f.up2.calls()) != 0 {
		t.Errorf("%d, %d calls to the second deployment", r.status, len(f.up2.calls()))
	}
}

// A later token keeps the run as long as it lives, and a run with a call in flight is never
// forgotten to make room.
func TestRunBudgetKeepsLiveAndBusyRuns(t *testing.T) {
	full := func() *fixture {
		return newFixtureOpts(t, func(o *Options) { o.MaxRunBudgets = 1 }, one(noReserve)...)
	}
	refused := func(f *fixture) {
		t.Helper()
		r := f.askTrace(otherTrace, f.budgeted(otherTrace, "agent-a", roomy()), "chat-a")
		if r.status != 503 {
			t.Errorf("a second run: %d %s", r.status, r.body)
		}
	}
	f := full()
	f.up1.set(calling())
	served(t, f.ask(f.budgeted(runTraceID, "agent-a", roomy())))
	f.clock.Advance(50 * time.Minute)
	served(t, f.ask(f.budgeted(runTraceID, "agent-a", roomy()))) // lives to 110 minutes
	f.clock.Advance(20 * time.Minute)
	refused(f)

	f = full()
	h, arrived, release := holding(calling())
	f.up1.set(h)
	tok := f.budgeted(runTraceID, "agent-a", roomy())
	done := make(chan reply)
	go func() { done <- f.ask(tok) }()
	<-arrived
	f.clock.Advance(2 * time.Hour)
	f.up3.set(calling())
	refused(f)
	close(release)
	served(t, <-done)
}

func TestRunBudgetParallelToolCallsOffNearTheLimit(t *testing.T) {
	f := newFixture(t, one()...)
	f.up1.set(calling("lake.query"))
	tok := f.budgeted(runTraceID, "agent-a", toolBudget(4))
	served(t, f.ask(tok, "tools", agentTools))
	if _, _, parallel := f.sentTools(); parallel != nil {
		t.Errorf("4 calls left: parallel_tool_calls %v", parallel)
	}
	served(t, f.ask(tok, "tools", agentTools, "parallel_tool_calls", true))
	if names, _, parallel := f.sentTools(); parallel != false || len(names) != 4 {
		t.Errorf("3 calls left: tools %v, parallel_tool_calls %v", names, parallel)
	}
	served(t, f.ask(tok))
	if _, _, parallel := f.sentTools(); parallel != nil {
		t.Errorf("no tools: parallel_tool_calls %v", parallel)
	}
}

// A run passes max_tool_calls by at most the calls of one reply.
func TestRunBudgetOvershootIsOneReply(t *testing.T) {
	f := newFixture(t, one()...)
	f.up1.set(calling("lake.query", "lake.query", "lake.query"))
	tok := f.budgeted(runTraceID, "agent-a", toolBudget(2))
	total := 0
	for range 6 {
		r := f.ask(tok, "tools", agentTools)
		if r.status != 200 {
			break
		}
		if names, _, _ := f.sentTools(); slices.Contains(names, "lake.query") {
			total += 3
		}
	}
	if total != 3 {
		t.Errorf("%d calls of the run's own tools ran past a limit of 2", total)
	}
}

// All attempts and fallbacks spend one budget, a discarded attempt's tokens included.
func TestRunBudgetAttemptsAndFallbacksShareOne(t *testing.T) {
	garbage := func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		_, _ = w.Write([]byte("not a reply"))
	}
	for _, c := range []struct {
		budget   int64
		upstream int // calls to up2
		status   int
	}{{150, 0, 403}, {200, 1, 200}} {
		f := newFixture(t, bound(""), noReserve)
		f.up1.set(garbage)
		f.up2.set(calling())
		tok := f.budgeted(runTraceID, "agent-a", outputBudget(c.budget))
		r := f.ask(tok, "max_tokens", 100)
		if r.status != c.status || len(f.up2.calls()) != c.upstream || len(f.up3.calls()) != 0 {
			t.Errorf("budget %d: %d %s, %d and %d later calls", c.budget, r.status, r.body, len(f.up2.calls()), len(f.up3.calls()))
		}
		if c.status == 403 {
			exhausted(t, r, "output_tokens")
		}
		// 100 for the discarded attempt and 90 for the served one
		exhausted(t, f.ask(tok, "max_tokens", 100), "output_tokens")
	}
	// a fallback role's reply is counted on the same run
	f := newFixture(t, bound(""), noReserve)
	f.up1.set(status(500))
	f.up2.set(status(500))
	f.up3.set(calling())
	tok := f.budgeted(runTraceID, "agent-a", outputBudget(100))
	served(t, f.ask(tok, "max_tokens", 100))
	exhausted(t, f.ask(tok, "max_tokens", 100), "output_tokens")
}

// A fallback that costs more than the run has left is skipped; the run is not spent for it.
func TestRunBudgetDearerFallbackIsSkipped(t *testing.T) {
	f := newFixture(t, bound(""), noReserve, func(cfg map[string]any) {
		roleOf(cfg, "chat-a")["cost_per_1k_tokens"] = 100.0
		roleOf(cfg, "chat-b")["cost_per_1k_tokens"] = 1000.0
	})
	f.up1.set(status(500))
	f.up2.set(status(500))
	max := trace.MicroUSD(50 * 1_000_000)
	tok := f.budgeted(runTraceID, "agent-a", roomy(func(b *trace.Budgets) { b.MaxCost = &max }))
	r := f.ask(tok, "max_tokens", 100)
	if r.status != 502 || len(f.up3.calls()) != 0 {
		t.Errorf("%d %s, %d calls to the fallback", r.status, r.body, len(f.up3.calls()))
	}
}

// Upstream error statuses cost nothing, and a wrap-up turn that served nothing is not used up.
func TestRunBudgetUpstreamErrorsCostNothing(t *testing.T) {
	f := newFixture(t, one(noReserve)...)
	tok := f.budgeted(runTraceID, "agent-a", outputBudget(100))
	wrap := f.budgeted(otherTrace, "agent-a", toolBudget(0))
	for _, code := range []int{400, 500, 429, 401} {
		f.up1.set(status(code))
		for range 3 {
			if r := f.ask(tok, "max_tokens", 100); r.status == 403 {
				t.Fatalf("after upstream %d: %s", code, r.body)
			}
			if r := f.askTrace(otherTrace, wrap, "chat-a"); r.status == 403 {
				t.Fatalf("wrap-up after upstream %d: %s", code, r.body)
			}
		}
	}
	f.up1.set(calling())
	served(t, f.ask(tok, "max_tokens", 100))
	served(t, f.askTrace(otherTrace, wrap, "chat-a"))
}

// A call the key's window refuses gives the run its reservation back.
func TestRunBudgetKeyLimitTakesNothingFromTheRun(t *testing.T) {
	f := newFixture(t, one(noReserve, func(cfg map[string]any) {
		cfg["keys"].([]any)[0].(map[string]any)["limits"] = map[string]any{"window_s": 60, "max_requests": 1, "max_tokens": nil}
	})...)
	f.up1.set(calling())
	served(t, f.ask(f.budgeted(runTraceID, "agent-a", roomy())))
	for _, c := range []struct {
		trace  string
		budget trace.Budgets
	}{{otherTrace, outputBudget(100)}, {"1234567890abcdef1234567890abcdef", toolBudget(0)}} {
		tok := f.budgeted(c.trace, "agent-a", c.budget)
		for range 3 {
			if r := f.askTrace(c.trace, tok, "chat-a", "max_tokens", 100); r.status != 429 {
				t.Fatalf("got %d %s, want the key's 429", r.status, r.body)
			}
		}
		f.clock.Advance(time.Minute)
		served(t, f.askTrace(c.trace, tok, "chat-a", "max_tokens", 100))
		f.clock.Advance(time.Minute)
		served(t, f.ask(f.budgeted(runTraceID, "agent-a", roomy())))
	}
}

func TestRunBudgetRemainingHeader(t *testing.T) {
	f := newFixture(t, one(noReserve)...)
	f.up1.set(calling("lake.query"))
	max := trace.MicroUSD(2_500_000)
	tok := f.budgeted(runTraceID, "agent-a", roomy(func(b *trace.Budgets) { b.MaxToolCalls, b.MaxCost = 5, &max }))
	first := f.ask(tok, "max_tokens", 100)
	served(t, first)
	in := estimateTokens(len(mustJSON(chatBody("chat-a", "max_tokens", 100))))
	want := fmt.Sprintf("input_tokens=%d, output_tokens=999900, tool_calls=5, cost_usd=2.5", 1_000_000-in)
	if got := first.header.Get(HeaderBudgetRemaining); got != want {
		t.Errorf("first: %q, want %q", got, want)
	}
	second := f.ask(tok, "max_tokens", 100, "stream", true)
	if got := second.header.Get(HeaderBudgetRemaining); !strings.Contains(got, "output_tokens=999810, tool_calls=4") {
		t.Errorf("second: %q", got)
	}
}

// Only a verified trace has a budget: an optional key's call without a token is what it is at a
// gateway that binds no key, however much it spends and whatever tools it names.
func TestRunBudgetUnverifiedCallsAreUntouched(t *testing.T) {
	type seenCall struct {
		status  int
		header  []string
		body    string
		up      map[string]any
		records []map[string]any
	}
	run := func(edit ...func(map[string]any)) seenCall {
		f := newFixture(t, edit...)
		f.up3.set(calling("shell", "shell"))
		var r reply
		for range 3 {
			r = f.do("POST", "/v1/chat/completions", localKey,
				chatBody("chat-b", "tools", agentTools, "parallel_tool_calls", true, "max_tokens", 100000), trace.Header, parentHdr)
		}
		var header []string
		for k, v := range r.header {
			if k != "Date" && k != "X-Request-Id" {
				header = append(header, k+": "+strings.Join(v, ","))
			}
		}
		slices.Sort(header)
		recs := f.records()
		for _, rec := range recs {
			for _, k := range append([]string{"ts", "turn_id", "duration_ms", "ttft_ms", "deployment"}, traceKeys...) {
				delete(rec, k)
			}
		}
		calls := f.up3.calls()
		return seenCall{r.status, header, string(r.body), calls[len(calls)-1].body, recs}
	}
	noLimit := func(cfg map[string]any) { cfg["keys"].([]any)[1].(map[string]any)["limits"] = nil }
	want := run(noLimit)
	got := run(bound(""), func(cfg map[string]any) { cfg["run_wrap_up_turns"] = 0 })
	if !reflect.DeepEqual(got, want) {
		a, _ := json.Marshal(fmt.Sprint(got))
		b, _ := json.Marshal(fmt.Sprint(want))
		t.Errorf("an unverified call differs:\n%s\n%s", a, b)
	}
}

// The store is bounded: a new run past it is refused, and no live run is forgotten to make room.
func TestRunBudgetStoreIsBounded(t *testing.T) {
	f := newFixtureOpts(t, func(o *Options) { o.MaxRunBudgets = 1 }, one(noReserve)...)
	f.up1.set(calling())
	tok := f.budgeted(runTraceID, "agent-a", outputBudget(100))
	served(t, f.ask(tok, "max_tokens", 100))
	other := f.budgeted(otherTrace, "agent-a", roomy())
	r := f.askTrace(otherTrace, other, "chat-a")
	if _, code := r.errCode(t); r.status != 503 || code != "run_budget_unavailable" {
		t.Errorf("a run past the bound: %d %s", r.status, r.body)
	}
	exhausted(t, f.ask(tok, "max_tokens", 100), "output_tokens")
	// once the first run's token has expired its place is free
	f.clock.Advance(2 * time.Hour)
	served(t, f.askTrace(otherTrace, f.budgeted(otherTrace, "agent-a", roomy()), "chat-a"))
}

// Counters outlive a token's exp while there is room: a later token of the same trace goes on.
func TestRunBudgetIsNotForgottenAtExpiry(t *testing.T) {
	f := newFixture(t, one(noReserve)...)
	f.up1.set(calling())
	served(t, f.ask(f.budgeted(runTraceID, "agent-a", outputBudget(100)), "max_tokens", 100))
	f.clock.Advance(3 * time.Hour)
	exhausted(t, f.ask(f.budgeted(runTraceID, "agent-a", outputBudget(100)), "max_tokens", 100), "output_tokens")
}

func TestRunBudgetConfig(t *testing.T) {
	for field, bad := range map[string]any{"run_wrap_up_turns": -1, "run_wrap_up_reserve_tokens": 2 << 20} {
		cfg := baseConfig("http://a.example.com", "http://b.example.com", "http://c.example.com", "http://d.example.com")
		cfg[field] = bad
		if _, err := ParseConfig(mustJSON(cfg)); err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("%s %v: %v", field, bad, err)
		}
	}
}

// A refusal that only calls in flight cause is marked budget_held in its record; one of a spent
// budget is not.
func TestRunBudgetHeldRefusalIsMarked(t *testing.T) {
	f := newFixture(t, one(noReserve)...)
	h, _, release := holding(calling())
	f.up1.set(h)
	tok := f.budgeted(runTraceID, "agent-a", outputBudget(100))
	together(t, 2, release, func() reply { return f.ask(tok, "max_tokens", 100) })
	f.ask(tok, "max_tokens", 100000) // more than the budget ever had
	var held, spent int
	for _, r := range f.records() {
		if r["error_code"] != codeRunBudgetExhausted {
			continue
		}
		if r["budget_held"] == true {
			held++
		} else {
			spent++
		}
	}
	if held != 1 || spent != 1 {
		t.Fatalf("%d held and %d spent refusals recorded, want 1 and 1", held, spent)
	}
}
