// SPDX-License-Identifier: Apache-2.0

package runspend

import (
	"context"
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
	s := Sum(got, "t")
	if s.Total.InputTokens != 10 || s.Largest.InputTokens != 7 || !s.Refused || Sum(got, "").Total.InputTokens != 0 {
		t.Fatalf("%+v", s)
	}
	if _, err := NewClient(srv.URL, "another-key").Records(context.Background(), "hnx/run-1", time.Unix(0, 0), time.Unix(9, 0)); err == nil {
		t.Fatal("a refused read is no error")
	}
}

func TestOverAllowsOneCall(t *testing.T) {
	calls, cost := int64(0), 1.0
	b := Budgets{InputTokens: 10, OutputTokens: 10, CostUSD: &cost, ToolCalls: &calls}
	at := Spend{Total: Amounts{InputTokens: 30, OutputTokens: 10, CostUSD: 1, ToolCalls: 2}, Largest: Amounts{InputTokens: 20, ToolCalls: 2}}
	if d := at.Over(b); d != "" {
		t.Fatalf("within one call: %s", d)
	}
	for want, s := range map[string]Spend{
		"input_tokens":  {Total: Amounts{InputTokens: 31}, Largest: Amounts{InputTokens: 20}},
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
	}
}
