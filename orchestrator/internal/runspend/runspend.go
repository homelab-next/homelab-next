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
	// KeyAlias is the alias of the gateway key that sent the call.
	KeyAlias string `json:"key"`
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
	// WrapUp: the gateway has served a call of the run in wrap-up, which may pass a limit further.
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
	// WrapUpCalls is how many tool calls wrap-up may make; nil is defaultWrapUpCalls.
	WrapUpCalls *int64
}

const (
	// inFlight is how many replies past a limit Over allows. The gateway lets through one reply
	// a call in flight and nothing here says how many a run has, so it is taken to be two of
	// the largest, and never more than the limit again: the offending reply cannot buy itself
	// any allowance.
	inFlight = 2
	// wrapReserve and defaultWrapUpCalls are the gateway's defaults: the tokens it keeps back
	// for wrap-up (at most a quarter of a budget) and wrap-up's tool calls.
	wrapReserve        = 4096
	defaultWrapUpCalls = 2
)

// Over is the first budget s is past by more than the replies that can be in flight at once, ""
// for none. It is the backstop behind the gateway, slower than it and never its replacement: a
// run the gateway has served in wrap-up gets wrap-up's worth on top, the reserve and as much
// again for its turns (for tool calls, wrap-up's calls).
func (s Spend) Over(b Budgets) string {
	tokens := func(total, largest, limit int64) bool {
		spare := min(inFlight*largest, limit)
		if s.WrapUp {
			spare += spare + min(wrapReserve, limit/4)
		}
		return total-spare > limit
	}
	if b.InputTokens > 0 && tokens(s.Total.InputTokens, s.Largest.InputTokens, b.InputTokens) {
		return "input_tokens"
	}
	if b.OutputTokens > 0 && tokens(s.Total.OutputTokens, s.Largest.OutputTokens, b.OutputTokens) {
		return "output_tokens"
	}
	if b.CostUSD != nil {
		spare := min(inFlight*s.Largest.CostUSD, *b.CostUSD)
		if s.WrapUp {
			spare += spare + *b.CostUSD/4
		}
		if s.Total.CostUSD-spare > *b.CostUSD+1e-9 {
			return "cost_usd"
		}
	}
	if b.ToolCalls != nil {
		spare := min(inFlight*s.Largest.ToolCalls, *b.ToolCalls)
		if s.WrapUp {
			calls := int64(defaultWrapUpCalls)
			if b.WrapUpCalls != nil {
				calls = *b.WrapUpCalls
			}
			spare += calls
		}
		if s.Total.ToolCalls-spare > *b.ToolCalls {
			return "tool_calls"
		}
	}
	return ""
}

// Sum adds up the run's records, each turn once: the verified ones of its trace, and those of its
// trace or gateway tag sent with the key alias, the profile's. Any key can write a tag or an
// unverified trace, so without that alias nothing but a verified record counts. Only a verified
// record says the budget is refused.
func Sum(records []Record, traceID, tag, alias string) Spend {
	var s Spend
	seen := map[string]bool{}
	for _, r := range records {
		ofTrace := traceID != "" && r.TraceID == traceID
		verified := ofTrace && r.TraceVerified
		own := alias != "" && r.KeyAlias == alias && (ofTrace || (tag != "" && r.GatewayTag == tag))
		if (!verified && !own) || (r.TurnID != "" && seen[r.TurnID]) {
			continue
		}
		seen[r.TurnID] = true
		s.Records++
		if verified && !r.BudgetHeld && r.Status == http.StatusForbidden && r.ErrorCode == "run_budget_exhausted" {
			s.Refused = true
		}
		s.WrapUp = s.WrapUp || (verified && r.BudgetPhase == "wrap-up")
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

// Dropped is the gateway's usage_records_dropped, the records it lost since it started.
func (c *Client) Dropped(ctx context.Context) (uint64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/healthz", nil)
	if err != nil {
		return 0, errors.New("the health request cannot be built")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("read the gateway's health: %w: %w", ErrUnreachable, err)
	}
	defer resp.Body.Close()
	var body struct {
		Dropped *uint64 `json:"usage_records_dropped"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body) != nil || body.Dropped == nil {
		return 0, fmt.Errorf("read the gateway's health: HTTP %d without usage_records_dropped", resp.StatusCode)
	}
	return *body.Dropped, nil
}
