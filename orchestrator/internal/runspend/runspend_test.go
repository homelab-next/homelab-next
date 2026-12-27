// SPDX-License-Identifier: Apache-2.0

package runspend

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRecordsReadsPagesWithItsKeyAndSumsEachTurnOnce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer example-telemetry-key" || r.URL.Query().Get("tag") != "hnx/run-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("start") == "1000" {
			fmt.Fprint(w, `{"truncated":true,"records":[{"turn_id":"1","key":"a","ts":"1970-01-01T00:20:00Z","trace_id":"t","input_tokens":7,"cost_usd":0.5}]}`)
			return
		}
		fmt.Fprint(w, `{"records":[{"turn_id":"1","key":"a","trace_id":"t","input_tokens":7},{"turn_id":"2","key":"a","trace_id":"t","input_tokens":3,"tool_calls":null},
			{"turn_id":"3","trace_id":"t","status":403,"error_code":"run_budget_exhausted","trace_verified":true}]}`)
	}))
	defer srv.Close()
	got, err := NewClient(srv.URL+"/", "example-telemetry-key").Records(context.Background(), "hnx/run-1", time.Unix(1000, 0), time.Unix(9000, 0))
	if err != nil {
		t.Fatal(err)
	}
	s := Sum(got, "t", "hnx/run-1", "a")
	if s.Total.InputTokens != 10 || s.Largest.InputTokens != 7 || !s.Refused || s.Records != 3 || Sum(got, "", "", "a").Records != 0 {
		t.Fatalf("%+v", s)
	}
	if _, err := NewClient(srv.URL, "another-key").Records(context.Background(), "hnx/run-1", time.Unix(0, 0), time.Unix(9, 0)); err == nil {
		t.Fatal("a refused read is no error")
	}
}

// A key bound to no run tokens writes no trace: the run is found by its tag, each turn once, in
// the records of the profile's key alone. A stranger's key that writes the tag or the trace
// counts for nothing, and with no alias only a verified record counts.
func TestOnlyTheProfilesKeyOrAVerifiedTraceCounts(t *testing.T) {
	records := []Record{{TurnID: "1", KeyAlias: "a", GatewayTag: "hnx/run-1", InputTokens: 1},
		{TurnID: "2", KeyAlias: "a", TraceID: "t", InputTokens: 2}, {TurnID: "3", TraceID: "t", TraceVerified: true, InputTokens: 4},
		{TurnID: "3", TraceID: "t", TraceVerified: true, InputTokens: 4}, {TurnID: "4", KeyAlias: "a", GatewayTag: "hnx/run-2", InputTokens: 8},
		{TurnID: "5", KeyAlias: "stranger", GatewayTag: "hnx/run-1", InputTokens: 16},
		{TurnID: "6", KeyAlias: "stranger", TraceID: "t", InputTokens: 32}}
	if s := Sum(records, "t", "hnx/run-1", "a"); s.Total.InputTokens != 7 || s.Records != 3 {
		t.Fatalf("%+v", s)
	}
	if s := Sum(records, "t", "hnx/run-1", ""); s.Total.InputTokens != 4 || s.Records != 1 {
		t.Fatalf("no alias: %+v", s)
	}
}

// Only a verified refusal of a spent budget says so: not an unverified one, and not one that
// calls in flight caused.
func TestOnlyAVerifiedSpentRefusalIsRefused(t *testing.T) {
	refusal := Record{KeyAlias: "a", TraceID: "t", GatewayTag: "hnx/run-1", Status: 403, ErrorCode: "run_budget_exhausted"}
	verified := refusal
	verified.TraceVerified = true
	held := verified
	held.BudgetHeld = true
	for name, c := range map[string]struct {
		r    Record
		want bool
	}{"verified": {verified, true}, "unverified": {refusal, false}, "held": {held, false}} {
		if got := Sum([]Record{c.r}, "t", "hnx/run-1", "a").Refused; got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The telemetry key is for the configured address alone.
func TestARedirectIsNotFollowed(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		fmt.Fprint(w, `{"records":[]}`)
	}))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
	defer srv.Close()
	_, err := NewClient(srv.URL, "example-telemetry-key").Records(context.Background(), "hnx/run-1", time.Unix(0, 0), time.Unix(9, 0))
	if err == nil || reached || errors.Is(err, ErrUnreachable) {
		t.Fatalf("reached %v: %v", reached, err)
	}
}

// Over waits for more than the replies that can be in flight.
func TestOverAllowsTheRepliesInFlight(t *testing.T) {
	calls, cost := int64(10), 1.0
	b := Budgets{InputTokens: 100, OutputTokens: 10, CostUSD: &cost, ToolCalls: &calls}
	at := Spend{Total: Amounts{InputTokens: 140, OutputTokens: 10, CostUSD: 1, ToolCalls: 14}, Largest: Amounts{InputTokens: 20, ToolCalls: 2}}
	if d := at.Over(b); d != "" {
		t.Fatalf("within two calls: %s", d)
	}
	for want, s := range map[string]Spend{
		"input_tokens":  {Total: Amounts{InputTokens: 141}, Largest: Amounts{InputTokens: 20}},
		"output_tokens": {Total: Amounts{OutputTokens: 11}},
		"cost_usd":      {Total: Amounts{CostUSD: 1.01}},
		"tool_calls":    {Total: Amounts{ToolCalls: 11}},
	} {
		if got := s.Over(b); got != want {
			t.Errorf("%s: %q", want, got)
		}
		if got := s.Over(Budgets{}); got != "" {
			t.Errorf("no budget: %q", got)
		}
	}
}

// The offending reply buys no allowance past the limit again.
func TestOneReplyCannotBuyItsOwnAllowance(t *testing.T) {
	calls, cost := int64(10), 1.0
	for want, c := range map[string]struct {
		spent Amounts
		b     Budgets
	}{
		"tool_calls":   {Amounts{ToolCalls: 500}, Budgets{ToolCalls: &calls}},
		"input_tokens": {Amounts{InputTokens: 201}, Budgets{InputTokens: 100}},
		"cost_usd":     {Amounts{CostUSD: 2.01}, Budgets{CostUSD: &cost}},
	} {
		s := Spend{Total: c.spent, Largest: c.spent}
		if got := s.Over(c.b); got != want {
			t.Errorf("%s: %q", want, got)
		}
	}
}

// A wrap-up record allows more and exempts nothing.
func TestWrapUpIsALargerAllowanceNotAnExemption(t *testing.T) {
	calls, wraps := int64(10), int64(3)
	b := Budgets{InputTokens: 100_000, ToolCalls: &calls, WrapUpCalls: &wraps}
	for _, c := range []struct {
		total, largest Amounts
		want           string
	}{
		{Amounts{InputTokens: 10_000_000}, Amounts{InputTokens: 50_000}, "input_tokens"},
		// two calls in flight, two wrap-up turns' worth and the reserve
		{Amounts{InputTokens: 100_000 + 2*20_000 + 4096}, Amounts{InputTokens: 10_000}, ""},
		{Amounts{InputTokens: 100_000 + 2*20_000 + 4097}, Amounts{InputTokens: 10_000}, "input_tokens"},
		{Amounts{ToolCalls: 10 + 2 + 3}, Amounts{ToolCalls: 1}, ""},
		{Amounts{ToolCalls: 10 + 2 + 3 + 1}, Amounts{ToolCalls: 1}, "tool_calls"},
	} {
		s := Spend{Total: c.total, Largest: c.largest, WrapUp: true}
		if got := s.Over(b); got != c.want {
			t.Errorf("%+v: %q, want %q", c.total, got, c.want)
		}
	}
}

func TestDroppedReadsTheGatewaysCount(t *testing.T) {
	body := `{"status":"ok","usage_records_dropped":3}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "example-telemetry-key")
	if n, err := c.Dropped(context.Background()); n != 3 || err != nil {
		t.Fatal(n, err)
	}
	body = `{"status":"ok"}`
	if _, err := c.Dropped(context.Background()); err == nil {
		t.Fatal("a reply without the count is no count")
	}
}
