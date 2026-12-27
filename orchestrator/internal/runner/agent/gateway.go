// SPDX-License-Identifier: Apache-2.0

package agent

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

// GatewayRecord is what the launcher reads of one of the gateway's usage records (ADR-0038
// decision 6): its status and error code, in the order the gateway recorded them.
type GatewayRecord struct {
	Status    int
	ErrorCode string
	// BudgetHeld: a run_budget_exhausted refusal made only for calls in flight, not a spent budget.
	BudgetHeld bool
}

// GatewayView is what the launcher may read of the gateway's own records (ADR-0047 decision 8):
// they corroborate a session's claims and its progress (ADR-0051 decisions 4, 6 and 10).
type GatewayView interface {
	// Records are the gateway's records for tag since since, oldest first.
	Records(ctx context.Context, tag string, since time.Time) ([]GatewayRecord, error)
	// Dropped is the gateway's usage_records_dropped, cumulative since it started.
	Dropped(ctx context.Context) (uint64, error)
	// Watermark is the time up to which the gateway's records are complete; zero when the
	// gateway does not say, which freezes the stall timer and leaves every claim uncorroborated but
	// ContextExceeded on a context_length_exceeded record.
	Watermark(ctx context.Context) (time.Time, error)
}

// HTTPGateway reads the controller's gateway (orchestrator/cmd/gateway): GET /v1/usage with the
// telemetry reader's key, and GET /healthz for usage_records_dropped and, when the gateway reports
// it, usage_written_through (the watermark). With a gateway that reports no watermark, the only
// claim corroborated is ContextExceeded, on a context_length_exceeded record
// (contextRefusalRecorded): any other is Internal and progress liveness never stalls a run (its
// ceiling bounds it).
type HTTPGateway struct {
	base    string
	keyFile string
	client  *http.Client
}

// NewHTTPGateway is the view of the gateway at base, read with the telemetry reader's key in
// keyFile (read at each request, never at load: a configuration check reads no secret).
func NewHTTPGateway(base, keyFile string) *HTTPGateway {
	return &HTTPGateway{
		base: strings.TrimSuffix(base, "/"), keyFile: keyFile,
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}},
	}
}

const maxGatewayReply = 8 << 20

func (g *HTTPGateway) get(ctx context.Context, path string, q url.Values, auth bool, out any) error {
	u := g.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	if auth {
		key, err := readSecret(g.keyFile)
		if err != nil {
			return fmt.Errorf("gateway_usage_key_file: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+string(key))
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("gateway %s: status %d", path, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxGatewayReply)).Decode(out)
}

// Records implements GatewayView.
func (g *HTTPGateway) Records(ctx context.Context, tag string, since time.Time) ([]GatewayRecord, error) {
	var doc struct {
		Records []struct {
			Status    int     `json:"status"`
			ErrorCode *string `json:"error_code"`
			Count     int     `json:"count"`
			// absent from every other record
			BudgetHeld bool `json:"budget_held"`
		} `json:"records"`
		Truncated bool `json:"truncated"`
	}
	q := url.Values{"tag": {tag}, "start": {strconv.FormatInt(since.Unix(), 10)}, "end": {strconv.FormatInt(time.Now().Unix()+1, 10)}}
	if err := g.get(ctx, "/v1/usage", q, true, &doc); err != nil {
		return nil, err
	}
	if doc.Truncated {
		return nil, errors.New("gateway /v1/usage: the reply was truncated")
	}
	out := make([]GatewayRecord, 0, len(doc.Records))
	for _, r := range doc.Records {
		rec := GatewayRecord{Status: r.Status, BudgetHeld: r.BudgetHeld}
		if r.ErrorCode != nil {
			rec.ErrorCode = *r.ErrorCode
		}
		for n := max(r.Count, 1); n > 0; n-- {
			out = append(out, rec)
		}
	}
	return out, nil
}

type healthz struct {
	Dropped      uint64 `json:"usage_records_dropped"`
	WrittenUntil string `json:"usage_written_through"`
}

// Dropped implements GatewayView.
func (g *HTTPGateway) Dropped(ctx context.Context) (uint64, error) {
	var h healthz
	if err := g.get(ctx, "/healthz", nil, false, &h); err != nil {
		return 0, err
	}
	return h.Dropped, nil
}

// Watermark implements GatewayView.
func (g *HTTPGateway) Watermark(ctx context.Context) (time.Time, error) {
	var h healthz
	if err := g.get(ctx, "/healthz", nil, false, &h); err != nil {
		return time.Time{}, err
	}
	if h.WrittenUntil == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, h.WrittenUntil)
}
