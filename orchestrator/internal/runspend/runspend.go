// SPDX-License-Identifier: Apache-2.0

// Package runspend reads what a run has spent from the gateway's usage records, by trace, with
// the telemetry reader's key (ADR-0047 decision 8). It decides from numbers and error codes only.
package runspend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Record is what the controller reads of one usage record (ADR-0038 decision 6).
type Record struct {
	TS            string  `json:"ts"`
	TurnID        string  `json:"turn_id"`
	Status        int     `json:"status"`
	ErrorCode     string  `json:"error_code"`
	InputTokens   int64   `json:"input_tokens"`
	OutputTokens  int64   `json:"output_tokens"`
	CostUSD       float64 `json:"cost_usd"`
	ToolCalls     int64   `json:"tool_calls"`
	BudgetPhase   string  `json:"budget_phase"`
	TraceID       string  `json:"trace_id"`
	TraceVerified bool    `json:"trace_verified"`
}

// Spend is a run's recorded spend, and the largest single call's part of each.
type Spend struct {
	Total, Largest Amounts
	// Refused: the gateway refused a verified call of the run with run_budget_exhausted.
	Refused bool
}

// Amounts are the four budgeted quantities. ToolCalls leaves out the wrap-up turns', which the
// gateway grants past the budget.
type Amounts struct {
	InputTokens, OutputTokens, ToolCalls int64
	CostUSD                              float64
}

// Budgets are the limits Over judges by; a zero limit of tokens or cost, and a nil ToolCalls, is
// none.
type Budgets struct {
	InputTokens, OutputTokens int64
	CostUSD                   *float64
	ToolCalls                 *int64
}

// Over is the first budget s passed by more than one call (decision 8 allows one call's
// reservation and one reply's tool calls, which the gateway itself lets through), "" for none.
func (s Spend) Over(b Budgets) string {
	switch {
	case b.InputTokens > 0 && s.Total.InputTokens-s.Largest.InputTokens > b.InputTokens:
		return "input_tokens"
	case b.OutputTokens > 0 && s.Total.OutputTokens-s.Largest.OutputTokens > b.OutputTokens:
		return "output_tokens"
	case b.CostUSD != nil && s.Total.CostUSD-s.Largest.CostUSD > *b.CostUSD+1e-9:
		return "cost_usd"
	case b.ToolCalls != nil && s.Total.ToolCalls-s.Largest.ToolCalls > *b.ToolCalls:
		return "tool_calls"
	}
	return ""
}

// Sum adds up the records of trace traceID, each turn once.
func Sum(records []Record, traceID string) Spend {
	var s Spend
	seen := map[string]bool{}
	for _, r := range records {
		if traceID == "" || r.TraceID != traceID || (r.TurnID != "" && seen[r.TurnID]) {
			continue
		}
		seen[r.TurnID] = true
		if r.TraceVerified && r.Status == http.StatusForbidden && r.ErrorCode == "run_budget_exhausted" {
			s.Refused = true
		}
		calls := r.ToolCalls
		if r.BudgetPhase == "wrap-up" {
			calls = 0
		}
		s.Total.InputTokens += max(r.InputTokens, 0)
		s.Total.OutputTokens += max(r.OutputTokens, 0)
		s.Total.CostUSD += max(r.CostUSD, 0)
		s.Total.ToolCalls += max(calls, 0)
		s.Largest.InputTokens = max(s.Largest.InputTokens, r.InputTokens)
		s.Largest.OutputTokens = max(s.Largest.OutputTokens, r.OutputTokens)
		s.Largest.CostUSD = max(s.Largest.CostUSD, r.CostUSD)
		s.Largest.ToolCalls = max(s.Largest.ToolCalls, calls)
	}
	return s
}

// Client reads GET /v1/usage.
type Client struct {
	base, key string
	http      *http.Client
}

// NewClient reads the gateway at base with key, which it prints nowhere.
func NewClient(base, key string) *Client {
	return &Client{base: strings.TrimSuffix(base, "/"), key: key, http: &http.Client{
		Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil},
		// the key is for this address alone
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

const (
	maxReply = 8 << 20
	maxPages = 20
)

// Records are the records tagged tag from since to until. A reply the gateway cut short is read
// on from its last record.
func (c *Client) Records(ctx context.Context, tag string, since, until time.Time) ([]Record, error) {
	var out []Record
	start := since.Unix()
	for range maxPages {
		q := url.Values{"tag": {tag}, "start": {strconv.FormatInt(start, 10)}, "end": {strconv.FormatInt(until.Unix(), 10)}}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/v1/usage?"+q.Encode(), nil)
		if err != nil {
			return nil, errors.New("the usage request cannot be built")
		}
		req.Header.Set("Authorization", "Bearer "+c.key)
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, fmt.Errorf("read the gateway's usage records: %w", err)
		}
		var body struct {
			Records   *[]Record `json:"records"`
			Truncated bool      `json:"truncated"`
		}
		status := resp.StatusCode
		err = json.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(&body)
		_ = resp.Body.Close()
		if status != http.StatusOK {
			return nil, fmt.Errorf("read the gateway's usage records: HTTP %d", status)
		}
		if err != nil || body.Records == nil {
			return nil, errors.New("read the gateway's usage records: the reply is not one")
		}
		out = append(out, *body.Records...)
		if !body.Truncated || len(*body.Records) == 0 {
			break
		}
		last, err := time.Parse(time.RFC3339Nano, (*body.Records)[len(*body.Records)-1].TS)
		if err != nil || last.Unix() <= start {
			break
		}
		start = last.Unix()
	}
	// what was not read is left out: the sum is then a lower bound, which cancels no run wrongly
	return out, nil
}
