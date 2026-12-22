// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/gateway"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// The launcher's view and the gateway of this repository, read as one: the real handler answering
// the real HTTPGateway. A fake gateway here once reported a watermark the real one never sent, so
// every claim that needs one was uncorroborated in a deployment while its tests passed.

const (
	realAgentKey     = "synthetic-agent-key-0000000000000000"
	realTelemetryKey = "synthetic-telemetry-key-000000000000"
	realAdminKey     = "synthetic-admin-key-00000000000000000"
)

// realGateway serves this repository's gateway over an upstream that answers upstream, and the
// launcher's view of it.
func realGateway(t *testing.T, upstream http.HandlerFunc) (base string, view *HTTPGateway) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	doc, err := json.Marshal(map[string]any{
		"version": "1.0", "name": "test-lab", "admin_key_env": "HNX_SECRET_ADMIN",
		"roles": map[string]any{"main-reasoner": map[string]any{
			"kind": "chat", "max_context_tokens": 8192, "tlp_ceiling": "red", "leaves_lab": false,
			"fallbacks": []any{}, "limits": nil, "cost_per_1k_tokens": nil,
			"deployments": []any{map[string]any{"id": "main-reasoner-1", "backend": "svc-d1", "locality": "local",
				"protocol": "openai", "base_url": up.URL, "model": "m", "api_key_env": nil}},
		}},
		"keys": []any{map[string]any{"alias": "triage", "key_env": "HNX_SECRET_AGENT", "owner": "profile:triage",
			"data_tier": "local-only", "tlp_ceiling": "red", "roles": []any{"main-reasoner"}, "limits": nil}},
		"telemetry_reader": map[string]any{"key_env": "HNX_SECRET_TELEMETRY"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := gateway.ParseConfig(doc)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"HNX_SECRET_ADMIN": realAdminKey, "HNX_SECRET_AGENT": realAgentKey, "HNX_SECRET_TELEMETRY": realTelemetryKey}
	secrets, err := gateway.LoadSecrets(cfg, func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if err != nil {
		t.Fatal(err)
	}
	usage, err := gateway.OpenUsageLog(filepath.Join(t.TempDir(), "usage.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { usage.Close() })
	gw := httptest.NewServer(gateway.New(gateway.Options{Config: cfg, Secrets: secrets, Usage: usage}))
	t.Cleanup(gw.Close)
	key := filepath.Join(t.TempDir(), "telemetry.key")
	if err := os.WriteFile(key, []byte(realTelemetryKey), 0o600); err != nil {
		t.Fatal(err)
	}
	return gw.URL, NewHTTPGateway(gw.URL, key)
}

// realCall makes one model call of the session's tag and reads the whole reply.
func realCall(t *testing.T, base string, want int) {
	t.Helper()
	req, err := http.NewRequest("POST", base+"/v1/chat/completions",
		strings.NewReader(`{"model":"main-reasoner","messages":[{"role":"user","content":"synthetic"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+realAgentKey)
	req.Header.Set("X-HNX-Tag", session().GatewayTag)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("call: %d %s, want %d", resp.StatusCode, body, want)
	}
}

func TestHTTPGateway_TheRealGatewayReportsAWatermark(t *testing.T) {
	base, view := realGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
	})
	ctx := context.Background()
	since := time.Now().Add(-time.Second)
	realCall(t, base, 200)
	end := time.Now()
	deadline := end.Add(5 * time.Second)
	for {
		wm, err := view.Watermark(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if wm.IsZero() {
			t.Fatal("the gateway reports no usage_written_through")
		}
		if !wm.Before(end) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the watermark %s never covered the call's end %s", wm, end)
		}
		time.Sleep(10 * time.Millisecond)
	}
	recs, err := view.Records(ctx, session().GatewayTag, since)
	if err != nil || len(recs) != 1 || recs[0].Status != 200 {
		t.Fatalf("records %v, %v", recs, err)
	}
	if d, err := view.Dropped(ctx); err != nil || d != 0 {
		t.Fatalf("dropped %d, %v", d, err)
	}
}

// An upstream's 400 that names no window is recorded as upstream_rejected, which corroborates the
// claim only against a gateway that says its records are complete (ADR-0051 decision 6).
func TestRun_AContextClaimIsCorroboratedByTheRealGateway(t *testing.T) {
	base, view := realGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":{"message":"synthetic refusal","type":"BadRequestError"}}`)
	})
	r := newRunner(t, func(c *Config) { c.Gateway, c.GatewayWait = view, DefaultGatewayWait })
	realCall(t, base, 400)
	_, err := withBody(r, "claim", "ContextExceeded").Run(context.Background(), session())
	if got := runner.ClassOf(err); got != runner.ContextExceeded {
		t.Fatalf("class %s, want %s (%v)", got, runner.ContextExceeded, err)
	}
}

// The gateway reads its whole usage file for each read of its records, so progress asks for them
// only when the stream claims a call it has not counted yet.
func TestProgress_ReadsTheRecordsOnlyForANewCall(t *testing.T) {
	g := &countingGateway{fakeGateway: &fakeGateway{}}
	r := newRunner(t, func(c *Config) { c.Gateway = g })
	out := t.TempDir()
	h := &run{out: out}
	usage := filepath.Join(out, "usage.jsonl")
	best := 0
	poll := func() {
		t.Helper()
		if _, ok := r.progress(context.Background(), h, "progress", usage, &best); !ok {
			t.Fatal("progress could not be judged")
		}
	}
	poll()
	if g.n != 0 {
		t.Fatalf("%d reads with no call in the stream", g.n)
	}
	g.set([]GatewayRecord{{Status: 200}})
	if err := os.WriteFile(usage, []byte(`{"type":"call","role":"main-reasoner","sized":true,"input_tokens":1,"output_tokens":1,"span_id":"00f067aa0ba902b7"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	poll()
	poll()
	if g.n != 1 || best != 1 {
		t.Fatalf("%d reads, %d calls counted; want one of each", g.n, best)
	}
}

type countingGateway struct {
	*fakeGateway
	n int
}

func (g *countingGateway) Records(ctx context.Context, tag string, since time.Time) ([]GatewayRecord, error) {
	g.n++
	return g.fakeGateway.Records(ctx, tag, since)
}
