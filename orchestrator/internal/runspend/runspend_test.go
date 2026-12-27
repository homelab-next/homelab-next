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
			fmt.Fprint(w, `{"truncated":true,"records":[{"turn_id":"1","ts":"1970-01-01T00:20:00Z","trace_id":"t","input_tokens":7,"cost_usd":0.5}]}`)
			return
		}
		fmt.Fprint(w, `{"records":[{"turn_id":"1","trace_id":"t","input_tokens":7},{"turn_id":"2","trace_id":"t","input_tokens":3,"tool_calls":null},
			{"turn_id":"3","trace_id":"t","status":403,"error_code":"run_budget_exhausted","trace_verified":true}]}`)
	}))
	defer srv.Close()
	got, err := NewClient(srv.URL+"/", "example-telemetry-key").Records(context.Background(), "hnx/run-1", time.Unix(1000, 0), time.Unix(9000, 0))
	if err != nil {
		t.Fatal(err)
	}
	s := Sum(got, "t", "hnx/run-1")
	if s.Total.InputTokens != 10 || s.Largest.InputTokens != 7 || !s.Refused || s.Records != 3 || Sum(got, "", "").Records != 0 {
		t.Fatalf("%+v", s)
	}
	if _, err := NewClient(srv.URL, "another-key").Records(context.Background(), "hnx/run-1", time.Unix(0, 0), time.Unix(9, 0)); err == nil {
		t.Fatal("a refused read is no error")
	}
}

// A key bound to no run tokens writes no trace: the run is found by its tag, each turn once.
func TestSumFindsARunByItsTagOrItsTrace(t *testing.T) {
	s := Sum([]Record{{TurnID: "1", GatewayTag: "hnx/run-1", InputTokens: 1},
		{TurnID: "2", TraceID: "t", InputTokens: 2}, {TurnID: "3", TraceID: "t", GatewayTag: "hnx/run-1", InputTokens: 4},
		{TurnID: "3", TraceID: "t", GatewayTag: "hnx/run-1", InputTokens: 4}, {TurnID: "4", GatewayTag: "hnx/run-2", InputTokens: 8}},
		"t", "hnx/run-1")
	if s.Total.InputTokens != 7 || s.Records != 3 {
		t.Fatalf("%+v", s)
	}
}

// Only a verified refusal of a spent budget says so: not an unverified one, and not one that
// calls in flight caused.
func TestOnlyAVerifiedSpentRefusalIsRefused(t *testing.T) {
	refusal := Record{TraceID: "t", GatewayTag: "hnx/run-1", Status: 403, ErrorCode: "run_budget_exhausted"}
	verified := refusal
	verified.TraceVerified = true
	held := verified
	held.BudgetHeld = true
	for name, c := range map[string]struct {
		r    Record
		want bool
	}{"verified": {verified, true}, "unverified": {refusal, false}, "held": {held, false}} {
		if got := Sum([]Record{c.r}, "t", "hnx/run-1").Refused; got != c.want {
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

// Over waits for more than the replies that can be in flight, and leaves a run in wrap-up alone.
func TestOverAllowsTheRepliesInFlightAndWrapUp(t *testing.T) {
	calls, cost := int64(0), 1.0
	b := Budgets{InputTokens: 10, OutputTokens: 10, CostUSD: &cost, ToolCalls: &calls}
	at := Spend{Total: Amounts{InputTokens: 50, OutputTokens: 10, CostUSD: 1, ToolCalls: 4}, Largest: Amounts{InputTokens: 20, ToolCalls: 2}}
	if d := at.Over(b); d != "" {
		t.Fatalf("within two calls: %s", d)
	}
	for want, s := range map[string]Spend{
		"input_tokens":  {Total: Amounts{InputTokens: 51}, Largest: Amounts{InputTokens: 20}},
		"output_tokens": {Total: Amounts{OutputTokens: 11}},
		"cost_usd":      {Total: Amounts{CostUSD: 1.01}},
		"tool_calls":    {Total: Amounts{ToolCalls: 1}},
	} {
		if got := s.Over(b); got != want {
			t.Errorf("%s: %q", want, got)
		}
		if got := s.Over(Budgets{}); got != "" {
			t.Errorf("no budget: %q", got)
		}
		s.WrapUp = true
		if got := s.Over(b); got != "" {
			t.Errorf("in wrap-up: %q", got)
		}
	}
}
