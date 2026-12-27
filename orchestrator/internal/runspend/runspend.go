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
	GatewayTag    string  `json:"gateway_tag"`
	// BudgetHeld: the refusal is only of calls in flight holding the rest, not a spent budget.
	BudgetHeld bool `json:"budget_held"`
}

// Spend is a run's recorded spend, and the largest single call's part of each.
type Spend struct {
	Total, Largest Amounts
	// Records is how many records of the run were found.
	Records int
	// Refused: the gateway refused a verified call of the run because a budget is spent.
	Refused bool
	// WrapUp: the gateway has served the run in wrap-up, so it is enforcing the run's budget.
	WrapUp bool
}

// Amounts are the four budgeted quantities.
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

// inFlight is how many replies past a limit Over allows. The gateway lets through one reply a
// call in flight and nothing here says how many a run has, so it is taken to be two of the
// largest.
const inFlight = 2

// Over is the first budget s is past by more than the replies that can be in flight at once, ""
// for none. It is the backstop behind the gateway, slower than it and never its replacement: a
// run the gateway has in wrap-up is left to the gateway.
func (s Spend) Over(b Budgets) string {
	past := func(total, largest, limit int64) bool { return total-inFlight*largest > limit }
	switch {
	case s.WrapUp:
		return ""
	case b.InputTokens > 0 && past(s.Total.InputTokens, s.Largest.InputTokens, b.InputTokens):
		return "input_tokens"
	case b.OutputTokens > 0 && past(s.Total.OutputTokens, s.Largest.OutputTokens, b.OutputTokens):
		return "output_tokens"
	case b.CostUSD != nil && s.Total.CostUSD-inFlight*s.Largest.CostUSD > *b.CostUSD+1e-9:
		return "cost_usd"
	case b.ToolCalls != nil && past(s.Total.ToolCalls, s.Largest.ToolCalls, *b.ToolCalls):
		return "tool_calls"
	}
	return ""
}

// Sum adds up the run's records, each turn once: those of its gateway tag, which every call of
// the run carries whatever the key, and those of its trace. Only a verified record of the trace
// says the budget is refused.
func Sum(records []Record, traceID, tag string) Spend {
	var s Spend
	seen := map[string]bool{}
	for _, r := range records {
		ofTrace := traceID != "" && r.TraceID == traceID
		if (!ofTrace && (tag == "" || r.GatewayTag != tag)) || (r.TurnID != "" && seen[r.TurnID]) {
			continue
		}
		seen[r.TurnID] = true
		s.Records++
		if ofTrace && r.TraceVerified && !r.BudgetHeld && r.Status == http.StatusForbidden && r.ErrorCode == "run_budget_exhausted" {
			s.Refused = true
		}
		s.WrapUp = s.WrapUp || (ofTrace && r.TraceVerified && r.BudgetPhase == "wrap-up")
		s.Total.InputTokens += max(r.InputTokens, 0)
		s.Total.OutputTokens += max(r.OutputTokens, 0)
		s.Total.CostUSD += max(r.CostUSD, 0)
		s.Total.ToolCalls += max(r.ToolCalls, 0)
		s.Largest.InputTokens = max(s.Largest.InputTokens, r.InputTokens)
		s.Largest.OutputTokens = max(s.Largest.OutputTokens, r.OutputTokens)
		s.Largest.CostUSD = max(s.Largest.CostUSD, r.CostUSD)
		s.Largest.ToolCalls = max(s.Largest.ToolCalls, r.ToolCalls)
	}
	return s
}

// ErrUnreachable is a read that got no reply: the next read would get none either.
var ErrUnreachable = errors.New("the gateway cannot be reached")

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
	// a full page (10000 records) is about 8.5 MB
	maxReply = 32 << 20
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
			return nil, fmt.Errorf("read the gateway's usage records: %w: %w", ErrUnreachable, err)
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
