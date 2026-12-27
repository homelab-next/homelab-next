// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runspend"
)

// The controller's usage reader against the command's own /v1/usage: a call made with a run's
// tag by a key bound to no run token is found by the tag and summed.
func TestTheControllersReaderReadsTheGatewaysUsageRoute(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"x","object":"chat.completion","created":1,"model":"m","choices":[{"index":0,`+
			`"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],`+
			`"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}`)
	}))
	defer upstream.Close()
	cfg := writeConfig(t, "")
	raw := strings.Replace(config, "%s", "", 1)
	raw = strings.Replace(raw, "http://127.0.0.1:1", upstream.URL, 1) // no-raw-endpoint: allow the loopback placeholder of the test config
	raw = strings.Replace(raw, `"telemetry_reader":null`, `"telemetry_reader":{"key_env":"HNX_SECRET_TELEMETRY"}`, 1)
	if err := os.WriteFile(cfg, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0") // no-raw-endpoint: allow a loopback listener the test opens itself
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	base := "http://" + ln.Addr().String()
	telemetry := "the-telemetry-value-0123456789abcdef"
	lookup := env(map[string]string{"HNX_SECRET_ADMIN": adminValue, "HNX_SECRET_TELEMETRY": telemetry})
	usage := filepath.Join(t.TempDir(), "usage.jsonl")
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() {
		done <- run([]string{"-config", cfg, "-listen", ln.Addr().String(), "-usage", usage}, &out, &errb, lookup, ln)
	}()
	req, _ := http.NewRequest(http.MethodPost, base+"/v1/chat/completions",
		strings.NewReader(`{"model":"r","messages":[{"role":"user","content":"hello"}]}`))
	req.Header.Set("Authorization", "Bearer "+adminValue)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-HNX-Tag", "hnx/run-1")
	resp, err := http.DefaultClient.Do(req) // waits in the listener's queue until the gateway serves
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the call: %d %s", resp.StatusCode, body)
	}
	reader := runspend.NewClient(base, telemetry)
	var spend runspend.Spend
	for deadline := time.Now().Add(5 * time.Second); spend.Records == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		records, err := reader.Records(context.Background(), "hnx/run-1", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		// the tag alone counts for the alias that sent it, and for no other
		for _, r := range records {
			if other := runspend.Sum(records, "", "hnx/run-1", "another-alias"); other.Records != 0 {
				t.Fatalf("a stranger's alias: %+v", other)
			}
			spend = runspend.Sum(records, "", "hnx/run-1", r.KeyAlias)
		}
	}
	if spend.Records != 1 || spend.Total.InputTokens != 7 || spend.Total.OutputTokens != 3 || spend.Refused {
		t.Fatalf("%+v", spend)
	}
	if n, err := reader.Dropped(context.Background()); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("no shutdown")
	}
}
