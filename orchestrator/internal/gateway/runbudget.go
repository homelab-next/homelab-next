// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/trace"
)

// Run budgets (ADR-0047 decisions 6 and 7). A call with a verified run token spends one budget,
// that of its trace: input tokens, output tokens and cost are reserved at admission and settled
// on the reply, the tool calls the reply emitted are counted, and a run past its tool calls (or
// into the token reserve) is served a few calls in wrap-up before it is refused. A call without
// a verified token is not looked at. The counters are in memory: a restart starts them again,
// and the controller's backstop (decision 8) is what holds a run then.

const (
	// DefaultWrapUpTurns is how many model calls of a run are served in wrap-up when the config
	// does not say (run_wrap_up_turns).
	DefaultWrapUpTurns = 2
	// DefaultWrapUpReserveTokens is what token and cost budgets keep back for wrap-up when the
	// config does not say (run_wrap_up_reserve_tokens).
	DefaultWrapUpReserveTokens = 4096
	// DefaultMaxRunBudgets is how many runs' budgets are held at once.
	DefaultMaxRunBudgets = 65536

	// defaultWrapUpCalls is a token's wrap_up_calls when it has none.
	defaultWrapUpCalls = 2
	// parallelOffBelow: with fewer tool calls than this left, parallel tool calls are turned off.
	parallelOffBelow = 4

	// HeaderBudgetRemaining says what is left of a verified run's budget, after this call's
	// reservation: counts only.
	HeaderBudgetRemaining = "X-HNX-Budget-Remaining"

	phaseWrapUp            = "wrap-up"
	codeRunBudgetExhausted = "run_budget_exhausted"
	budgetInputTokens      = "input_tokens"
	budgetOutputTokens     = "output_tokens"
	budgetCostUSD          = "cost_usd"
	budgetToolCalls        = "tool_calls"
)

// defaultWrapUpTools is a token's wrap_up_tools when it has none (an empty list is none).
var defaultWrapUpTools = []string{"finding.file", "finding.write", "recall.ack"}

// wrapUpListed: a tool called name is one the wrap-up list allows. With every character outside
// [A-Za-z0-9] read as "_" the two are equal, or name ends with "_" and the listed one: a function
// name holds no dot, and a runtime puts its own prefix on an MCP tool.
// No security boundary: the names are the run's own request's, the broker decides what may be done.
func wrapUpListed(allowed []string, name string) bool {
	have := plainName(name)
	return slices.ContainsFunc(allowed, func(a string) bool {
		want := plainName(a)
		return want != "" && (have == want || strings.HasSuffix(have, "_"+want))
	})
}

func plainName(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, name)
}

// errRunBudgetsFull: the store is full of runs whose tokens still live. No run is forgotten to
// make room (it would start over with a fresh budget): the new one is refused.
var errRunBudgetsFull = &apiError{status: http.StatusServiceUnavailable, typ: "server_error",
	code: "run_budget_unavailable", retryAfter: time.Second,
	message: "run_budget_unavailable: the gateway holds as many run budgets as it can, so this run's call cannot be counted and is refused"}

// spend is what a call reserves or a run has spent: tokens, and cost in millionths of a dollar.
type spend struct{ in, out, cost int64 }

// spendOf is in and out tokens and their cost at per dollars per 1000 tokens. A count below 0
// is 0 and one past maxEstimate is maxEstimate.
func spendOf(in, out int, per float64) spend {
	s := spend{in: min(max(int64(in), 0), maxEstimate), out: min(max(int64(out), 0), maxEstimate)}
	// tokens/1000 x dollars x 10^6, rounded up; the subtraction keeps a whole result whole
	if c := math.Ceil(float64(s.in+s.out)*per*1000 - 1e-6); c > 0 {
		s.cost = int64(min(c, float64(math.MaxInt64/4)))
	}
	return s
}

func (a spend) add(b spend) spend { return spend{a.in + b.in, a.out + b.out, a.cost + b.cost} }
func (a spend) sub(b spend) spend { return spend{a.in - b.in, a.out - b.out, a.cost - b.cost} }

// over names the first budget that used plus res, keeping back margin, does not fit; "" when
// all do. A budget res takes nothing from is not judged.
func over(b *trace.Budgets, used, res, margin spend) string {
	switch {
	case res.in > 0 && used.in+res.in > b.MaxInputTokens-margin.in:
		return budgetInputTokens
	case res.out > 0 && used.out+res.out > b.MaxOutputTokens-margin.out:
		return budgetOutputTokens
	case res.cost > 0 && b.MaxCost != nil && used.cost+res.cost > int64(*b.MaxCost)-margin.cost:
		return budgetCostUSD
	}
	return ""
}

// runState is one run's counters, by trace id: all of the run's attempts and fallbacks spend it.
type runState struct {
	spent, held spend
	toolCalls   int64
	wrapTurns   int64  // wrap-up calls served or in flight
	wrapCalls   int64  // tool calls emitted by wrap-up replies
	reason      string // the budget the last wrap-up call was for
	closed      bool   // a wrap-up reply broke its bounds: every further call is refused
	open        int
	expires     time.Time // the latest exp of a token seen for the trace
}

// runHold is what one admitted call holds on its run until it is released or settled.
type runHold struct {
	st      *runState
	budgets trace.Budgets
	asked   spend // what admission reserved
	held    spend // what is reserved now (a dearer fallback reserves more)
	charged bool  // a discarded attempt was charged to the run
	done    bool

	wrap bool // this call is served in wrap-up
	turn bool // and takes one of the run's wrap-up turns
	// maxTokens is the max_tokens to send for a call that named none and whose budget has less
	// room than it would else reserve; 0 to send nothing
	maxTokens int64
	// strip: the request is sent without tools; narrow: only those of allowed stay
	strip, narrow bool
	allowed       []string // the tools a wrap-up reply may call
	serialOnly    bool     // parallel_tool_calls: false
}

// runBudgets holds every run's counters.
type runBudgets struct {
	mu             sync.Mutex
	now            func() time.Time
	turns, reserve int64
	max            int
	swept          time.Time
	runs           map[string]*runState
}

func newRunBudgets(c *Config, maxRuns int, now func() time.Time) *runBudgets {
	r := &runBudgets{now: now, turns: DefaultWrapUpTurns, reserve: DefaultWrapUpReserveTokens,
		max: maxRuns, runs: map[string]*runState{}}
	if c.RunWrapUpTurns != nil {
		r.turns = int64(*c.RunWrapUpTurns)
	}
	if c.RunWrapUpReserveTokens != nil {
		r.reserve = int64(*c.RunWrapUpReserveTokens)
	}
	if r.max <= 0 {
		r.max = DefaultMaxRunBudgets
	}
	return r
}

// state is the run's counters, made when new; nil when there is no room. A run is kept past its
// token's exp until room is needed, and never dropped before it or with a call in flight.
func (r *runBudgets) state(traceID string, expires time.Time) *runState {
	st := r.runs[traceID]
	if st == nil {
		if len(r.runs) >= r.max {
			// at most one sweep a second, however many calls are refused
			if now := r.now(); now.Sub(r.swept) >= time.Second {
				r.swept = now
				for id, old := range r.runs {
					if old.open == 0 && !now.Before(old.expires) {
						delete(r.runs, id)
					}
				}
			}
			if len(r.runs) >= r.max {
				return nil
			}
		}
		st = &runState{}
		r.runs[traceID] = st
	}
	if expires.After(st.expires) {
		st.expires = expires
	}
	return st
}

// margin is what b's token and cost budgets keep back for wrap-up: the reserve of input tokens,
// of output tokens, and the cost of that many, each at most a quarter of its budget.
func (r *runBudgets) margin(b *trace.Budgets, per float64) spend {
	m := spendOf(int(min(r.reserve, maxEstimate)), 0, per)
	m.out = min(m.in, max(b.MaxOutputTokens/4, 0))
	m.in = min(m.in, max(b.MaxInputTokens/4, 0))
	if b.MaxCost != nil {
		m.cost = min(m.cost, max(int64(*b.MaxCost)/4, 0))
	}
	return m
}

// room is how many output tokens a call of in input tokens still has beside used, keeping back
// margin.
func room(b *trace.Budgets, used, margin spend, in int, per float64) int64 {
	n := min(b.MaxOutputTokens-margin.out-used.out, maxEstimate)
	if b.MaxCost != nil && per > 0 {
		left := float64(int64(*b.MaxCost) - margin.cost - used.cost)
		n = min(n, int64(max(min(left/(per*1000), maxEstimate), 0))-int64(in))
	}
	for n > 0 && over(b, used, spendOf(in, int(n), per), margin) != "" {
		n-- // the cost of a reservation is rounded up
	}
	return max(n, 0)
}

// admit reserves in and out tokens for one call of the run, or refuses it. choices is 0 for a
// call that names its output limit; else out is what would be reserved for that many choices,
// and is clamped to what the run has room for. per is the requested role's cost, offers whether
// the request carries tools. remaining is HeaderBudgetRemaining's value.
//
// A call needs wrap-up when what the run has really spent leaves no room for it; one that only
// the reservations of calls in flight leave no room for is served in wrap-up and takes no turn.
func (r *runBudgets) admit(t *runTrace, in, out int, choices int64, per float64, offers bool) (h *runHold, remaining string, refusal *apiError) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.state(t.TraceID, t.Expires)
	if st == nil {
		return nil, "", errRunBudgetsFull
	}
	b := t.Budgets
	used := st.spent.add(st.held)
	res := spendOf(in, out, per)
	least := res // what must fit at all
	if choices > 0 {
		least = spendOf(in, int(min(int64(out), choices)), per)
	}
	margin := r.margin(&b, per)
	dim, needs := budgetToolCalls, st.toolCalls >= b.MaxToolCalls
	if !needs {
		dim = over(&b, st.spent, least, margin)
		needs = dim != ""
	}
	wrap := needs
	if !wrap {
		dim = over(&b, used, least, margin)
		wrap = dim != ""
	}
	refuse := func(dim string, held bool) (*runHold, string, *apiError) {
		return nil, remainingOf(&b, st), runBudgetRefusal(&b, st, dim, held)
	}
	// after wrap-up: a reply that broke its bounds, or every turn taken by a call that needs one
	switch {
	case st.closed:
		return refuse(st.reason, false)
	case needs && st.wrapTurns >= r.turns:
		return refuse(dim, false)
	}
	if hard := over(&b, used, least, spend{}); hard != "" {
		return refuse(hard, over(&b, st.spent, least, spend{}) == "")
	}
	h = &runHold{st: st, budgets: b, wrap: wrap, turn: needs}
	if wrap {
		margin = spend{}
	}
	if choices > 0 {
		if left := room(&b, used, margin, in, per); left < int64(out) {
			h.maxTokens = max(left/choices, 1)
			res = spendOf(in, int(h.maxTokens*choices), per)
		}
	}
	h.asked, h.held = res, res
	if wrap {
		st.reason = dim
		h.allowed = b.WrapUpTools
		if h.allowed == nil {
			h.allowed = defaultWrapUpTools
		}
		if st.wrapCalls >= wrapUpCalls(&b) {
			h.allowed = nil
		}
		h.narrow, h.strip = true, len(h.allowed) == 0
	}
	if needs {
		st.wrapTurns++
	}
	// near the limit each reply may hold one call: the run passes it by at most one reply a
	// call in flight
	h.serialOnly = offers && b.MaxToolCalls-st.toolCalls < parallelOffBelow
	st.held = st.held.add(res)
	st.open++
	return h, remainingOf(&b, st), nil
}

// charge is what a reply that reported u is charged on the run: what it reserved where u reports
// no count, and no less than that where the count is the gateway's estimate or not the last one.
func (h *runHold) charge(u tokenUsage) (in, out int) {
	of := func(v *int, asked int64) int {
		switch {
		case v == nil:
			return int(asked)
		case u.estimated || u.partial:
			return max(*v, int(asked))
		}
		return *v
	}
	return of(u.input, h.asked.in), of(u.output, h.asked.out)
}

func wrapUpCalls(b *trace.Budgets) int64 {
	if b.WrapUpCalls != nil {
		return *b.WrapUpCalls
	}
	return defaultWrapUpCalls
}

// cover is asked before every attempt: the call's reservation is raised to res (a fallback that
// costs more) and must still fit, discarded attempts counted. False: the attempt is not sent.
func (r *runBudgets) cover(h *runHold, res spend, per float64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	want := spend{max(h.held.in, res.in), max(h.held.out, res.out), max(h.held.cost, res.cost)}
	if want == h.held && !h.charged {
		return true
	}
	margin := spend{}
	if !h.wrap {
		margin = r.margin(&h.budgets, per)
	}
	if over(&h.budgets, h.st.spent.add(h.st.held).sub(h.held), want, margin) != "" {
		return false
	}
	h.st.held = h.st.held.sub(h.held).add(want)
	h.held = want
	return true
}

// refusalAfter is the refusal of a call no attempt of which answered, when what it asked for no
// longer fits the run's budget (discarded attempts spent it); else nil.
func (r *runBudgets) refusalAfter(h *runHold) *apiError {
	r.mu.Lock()
	defer r.mu.Unlock()
	used := h.st.spent.add(h.st.held)
	if !h.done {
		used = used.sub(h.held)
	}
	if dim := over(&h.budgets, used, h.asked, spend{}); dim != "" {
		others := h.st.held
		if !h.done {
			others = others.sub(h.held)
		}
		return runBudgetRefusal(&h.budgets, h.st, dim, others != spend{} && over(&h.budgets, h.st.spent, h.asked, spend{}) == "")
	}
	return nil
}

// charge spends s on the run for an attempt whose reply the gateway threw away.
func (r *runBudgets) charge(h *runHold, s spend) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h.st.spent = h.st.spent.add(s)
	h.charged = true
}

func (r *runBudgets) drop(h *runHold) {
	h.done = true
	h.st.held = h.st.held.sub(h.held)
	h.st.open--
}

// release takes back the reservation of a call that no deployment served: it spends nothing,
// and does not use up a wrap-up call.
func (r *runBudgets) release(h *runHold) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if h.done {
		return
	}
	r.drop(h)
	if h.turn {
		h.st.wrapTurns--
	}
}

// settle replaces the reservation with what the reply spent and counts its n tool calls, named
// in names (read for a wrap-up reply). violation: the reply of a wrap-up call named a tool outside its list, or called more
// than the run's wrap_up_calls; wrap-up is then over.
func (r *runBudgets) settle(h *runHold, s spend, calls int, names []string) (violation bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if h.done {
		return false
	}
	r.drop(h)
	h.st.spent = h.st.spent.add(s)
	n := int64(calls)
	h.st.toolCalls += n
	if !h.wrap || n == 0 {
		return false
	}
	violation = h.st.wrapCalls+n > wrapUpCalls(&h.budgets) ||
		slices.ContainsFunc(names, func(name string) bool { return !wrapUpListed(h.allowed, name) })
	h.st.wrapCalls += n
	h.st.closed = h.st.closed || violation
	return violation
}

// remaining is HeaderBudgetRemaining's value for a run, before a call is admitted.
func (r *runBudgets) remaining(t *runTrace) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.runs[t.TraceID]
	if st == nil {
		st = &runState{}
	}
	return remainingOf(&t.Budgets, st)
}

func remainingOf(b *trace.Budgets, st *runState) string {
	used := st.spent.add(st.held)
	s := fmt.Sprintf("input_tokens=%d, output_tokens=%d, tool_calls=%d",
		max(b.MaxInputTokens-used.in, 0), max(b.MaxOutputTokens-used.out, 0), max(b.MaxToolCalls-st.toolCalls, 0))
	if b.MaxCost != nil {
		s += ", cost_usd=" + usd(max(int64(*b.MaxCost)-used.cost, 0))
	}
	return s
}

// usd writes millionths of a dollar as the token's claims write an amount.
func usd(micro int64) string {
	out, _ := trace.MicroUSD(micro).MarshalJSON()
	return string(out)
}

// runBudgetRefusal is the 403 of decision 7: it names the budget, its limit and what is used.
// The message repeats them, which is all a Messages SDK may keep. held: only the reservations of
// calls in flight leave no room, and the message says so.
func runBudgetRefusal(b *trace.Budgets, st *runState, dim string, held bool) *apiError {
	var limit, have string
	switch dim {
	case budgetInputTokens:
		limit, have = fmt.Sprint(b.MaxInputTokens), fmt.Sprint(st.spent.in)
	case budgetOutputTokens:
		limit, have = fmt.Sprint(b.MaxOutputTokens), fmt.Sprint(st.spent.out)
	case budgetCostUSD:
		var m int64
		if b.MaxCost != nil {
			m = int64(*b.MaxCost)
		}
		limit, have = usd(m), usd(st.spent.cost)
	default:
		dim = budgetToolCalls
		limit, have = fmt.Sprint(b.MaxToolCalls), fmt.Sprint(st.toolCalls)
	}
	why := "the run's budget is spent, and waiting does not help"
	if held {
		why = "calls of the run in flight hold the rest of the budget"
	}
	return &apiError{status: http.StatusForbidden, typ: "permission_error", code: codeRunBudgetExhausted,
		message: fmt.Sprintf("%s: budget %s, limit %s, used %s: %s", codeRunBudgetExhausted, dim, limit, have, why),
		extra:   map[string]any{"budget": dim, "limit": json.Number(limit), "used": json.Number(have)},
		held:    held}
}

// ---- the request body ----

// toolFields are the request fields that offer tools or say how to call them. An engine that
// matches names without their case would read a variant, so each is matched that way.
var toolFields = []string{"tools", "tool_choice", "parallel_tool_calls", "functions", "function_call"}

// offersTools: the body carries a non-empty tools or functions value.
func offersTools(body map[string]json.RawMessage) bool {
	for k, v := range body {
		if (strings.EqualFold(k, "tools") || strings.EqualFold(k, "functions")) && filled(v) {
			return true
		}
	}
	return false
}

// shapeTools changes what is sent upstream as the call's hold says: the tools narrowed to the
// wrap-up list with tool_choice auto (never none), or taken out; parallel calls off near the
// limit, only where tools are offered.
func shapeTools(body map[string]json.RawMessage, h *runHold) {
	if h.narrow || h.strip {
		var tools, functions []json.RawMessage
		if !h.strip {
			tools = keptTools(body["tools"], h.allowed, "function", "custom")
			functions = keptTools(body["functions"], h.allowed)
		}
		for k := range body {
			if slices.ContainsFunc(toolFields, func(f string) bool { return strings.EqualFold(k, f) }) {
				delete(body, k)
			}
		}
		if len(tools) > 0 {
			body["tools"], body["tool_choice"] = mustJSON(tools), json.RawMessage(`"auto"`)
		}
		if len(functions) > 0 {
			body["functions"], body["function_call"] = mustJSON(functions), json.RawMessage(`"auto"`)
		}
	}
	if h.serialOnly && filled(body["tools"]) {
		for k := range body {
			if strings.EqualFold(k, "parallel_tool_calls") {
				delete(body, k)
			}
		}
		body["parallel_tool_calls"] = json.RawMessage("false")
	}
}

// keptTools are the entries of a tools or functions list whose name is in allowed. A tools
// entry is named inside one of the members wrappers (tools[].function.name), a functions entry
// by itself. Each is written again from its decoded members, so no name is given twice.
func keptTools(raw json.RawMessage, allowed []string, wrappers ...string) []json.RawMessage {
	var list []map[string]json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	var out []json.RawMessage
	for _, entry := range list {
		inner := entry
		if len(wrappers) > 0 {
			var kind string
			_ = json.Unmarshal(entry["type"], &kind)
			if !slices.Contains(wrappers, kind) {
				continue
			}
			inner = nil
			if json.Unmarshal(entry[kind], &inner) != nil || inner == nil {
				continue
			}
			entry = map[string]json.RawMessage{"type": mustJSON(kind), kind: mustJSON(inner)}
		}
		var name string
		if json.Unmarshal(inner["name"], &name) == nil && wrapUpListed(allowed, name) {
			out = append(out, mustJSON(entry))
		}
	}
	return out
}
