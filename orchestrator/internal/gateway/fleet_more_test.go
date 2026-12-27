// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fleetstop"
)

func TestAMarkedKeyIsAnAgents(t *testing.T) {
	f := newFleet(t, func(cfg map[string]any) { cfg["keys"].([]any)[1].(map[string]any)["agent"] = true })
	f.wantServed(f.chat(localKey, "chat-b"))
	f.stop("agents")
	f.wantStopped(f.chat(localKey, "chat-b"))
}

func TestTheMessagesListingAndCountAreStoppedToo(t *testing.T) {
	f := newFleet(t)
	f.stop("agents")
	f.wantStopped(f.do("GET", "/v1/models", "", nil, "x-api-key", agentKey, "anthropic-version", "2023-06-01"))
	f.wantStopped(f.do("POST", "/v1/messages/count_tokens", "", `{"model":"chat-a","messages":[]}`, "x-api-key", agentKey))
}

func TestAStartThatFailsIsNotAnswered200(t *testing.T) {
	f := newFleet(t)
	// a directory with something in it at the flag's name cannot be removed
	if err := os.MkdirAll(filepath.Join(f.flag, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := f.do("POST", "/admin/fleet/start", adminKey, nil)
	if _, code := r.errCode(t); r.status != 500 || code != "fleet_start_failed" {
		t.Errorf("start: %d %s", r.status, r.body)
	}
	f.wantStopped(f.chat(agentKey, "chat-a"))
}

func TestFleetRefusalsAreLoggedOnceASecondAndAtShutdown(t *testing.T) {
	var logs syncBuffer
	f := newFleet(t)
	f.server.log = slog.New(slog.NewTextHandler(&logs, nil))
	f.stop("agents")
	for range 3 {
		f.wantStopped(f.chat(agentKey, "chat-a"))
	}
	lines := func() int { return strings.Count(logs.String(), "calls refused: the fleet is stopped") }
	if lines() != 1 {
		t.Fatalf("%d lines for three refusals in a second: %s", lines(), logs.String())
	}
	f.server.LogPendingRefusals()
	if lines() != 2 || !strings.Contains(logs.String(), "refused=2") {
		t.Fatalf("the rest was not flushed: %s", logs.String())
	}
}

// onLog runs do when a message is logged.
type onLog struct {
	msg string
	do  func()
}

func (h onLog) Enabled(context.Context, slog.Level) bool { return true }
func (h onLog) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h onLog) WithGroup(string) slog.Handler            { return h }
func (h onLog) Handle(_ context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.do()
	}
	return nil
}

// A stop between the admission and the first attempt: nothing is sent and the limit is given back.
func TestAStopBeforeTheFirstAttemptTakesNothingFromTheLimits(t *testing.T) {
	dir := t.TempDir()
	sw := fleetstop.NewScoped("", filepath.Join(dir, "flag"))
	armed := true
	f := newEgress(t, func(o *Options) {
		o.Fleet = sw
		st, _, _ := releaseSettings(t)
		o.PromptCheck = st
		// the prompt check logs its verdict at the end of the admission
		o.Logger = slog.New(onLog{"prompt check", func() {
			if armed {
				armed = false
				_ = sw.Stop(fleetstop.ScopeAgents)
			}
		}})
	}, func(cfg map[string]any) {
		roleOf(cfg, "far")["limits"] = map[string]any{"window_s": 60, "max_requests": 1, "max_tokens": nil, "max_cost": nil}
	})
	wantRefusal(t, f.post("/v1/chat/completions", chatBody("far")), 403, "fleet_stopped")
	if n := len(f.far.calls()); armed || n != 0 {
		t.Fatalf("armed %v, %d upstream calls", armed, n)
	}
	if err := sw.Start(); err != nil {
		t.Fatal(err)
	}
	if r := f.post("/v1/chat/completions", chatBody("far")); r.status != 200 {
		t.Fatalf("the stopped call kept its reservation: %d %s", r.status, r.body)
	}
}

// A call the stop catches in admission spends no prompt release.
func TestAStoppedCallUsesUpNoRelease(t *testing.T) {
	sw := fleetstop.NewScoped("", filepath.Join(t.TempDir(), "flag"))
	st, _, rel := releaseSettings(t)
	f := newEgress(t, func(o *Options) { o.Fleet, o.PromptCheck = sw, st })
	body := mustJSON(userSays("use " + egressToken))
	writeRelease(t, rel, digest(body), strings.Repeat("c", 32))
	pr, pw := io.Pipe()
	done := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("POST", f.gw.URL+"/v1/chat/completions", pr)
		req.Header.Set("Authorization", "Bearer "+agentKey)
		req.Header.Set("X-HNX-TLP", "clear")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	if _, err := pw.Write(body[:10]); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); f.inflight.Load() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the call never arrived")
		}
	}
	// past the check after authentication once it holds a slot
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		f.server.inflight.mu.Lock()
		n := f.server.inflight.total
		f.server.inflight.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the call never took a slot")
		}
	}
	if err := sw.Stop(fleetstop.ScopeAgents); err != nil {
		t.Fatal(err)
	}
	_, _ = pw.Write(body[10:])
	_ = pw.Close()
	if status := <-done; status != 403 {
		t.Fatalf("stopped call: %d", status)
	}
	if err := sw.Start(); err != nil {
		t.Fatal(err)
	}
	if r := f.post("/v1/chat/completions", body); r.status != 200 {
		t.Fatalf("the release was used up: %d %s", r.status, r.body)
	}
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
