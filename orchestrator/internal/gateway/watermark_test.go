// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// watermark reads GET /healthz usage_written_through.
func (f *fixture) watermark() time.Time {
	f.t.Helper()
	s, _ := f.do("GET", "/healthz", "", nil).json(f.t)["usage_written_through"].(string)
	at, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		f.t.Fatalf("usage_written_through %q: %v", s, err)
	}
	return at
}

// patient keeps the gateway waiting on a held upstream longer than a check polls, so that a
// failing check fails there and not by the upstream timing out.
func patient(o *Options) { o.UpstreamTimeout = time.Minute }

// reaches waits for the watermark to be want: a record is queued after its reply has gone out.
func (f *fixture) reaches(want time.Time) {
	f.t.Helper()
	var got time.Time
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if got = f.watermark(); got.Equal(want) {
			return
		}
	}
	f.t.Fatalf("the watermark is %s, want %s", got, want)
}

func TestGatewayWatermarkIsNowWhenNothingIsOwedAndFollowsAClockStepBack(t *testing.T) {
	f := newFixture(t)
	f.reaches(f.clock.Now())
	f.clock.Advance(-time.Hour)
	f.reaches(f.clock.Now()) // no clamp: it never claims a time the clock has not reached
}

// A record still queued (here: the writer stalled in fsync) is not claimed, however late it gets.
func TestGatewayWatermarkStaysBehindAQueuedRecord(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	unstall := func() { once.Do(func() { close(release) }) }
	var ul *UsageLog
	f := newFixtureOpts(t, func(o *Options) {
		var err error
		ul, err = OpenUsageLogWith(t.TempDir()+"/u.jsonl", UsageOptions{
			sync: func(*os.File) error { <-release; return nil }})
		if err != nil {
			t.Fatal(err)
		}
		o.Usage = ul
	})
	t.Cleanup(func() { unstall(); ul.Close() })
	at := f.clock.Now()
	if r := f.chat(agentKey, "chat-a"); r.status != 200 {
		t.Fatalf("chat: %d %s", r.status, r.body)
	}
	f.waitIdle()
	f.clock.Advance(time.Minute)
	f.reaches(at)
	unstall()
	f.reaches(f.clock.Now())
}

// A held refusal is owed from the first refusal it stands for.
func TestGatewayWatermarkStaysBehindAHeldRefusal(t *testing.T) {
	f := newFixture(t)
	ul := f.usageLog
	at := f.clock.Now()
	rec := UsageRecord{TS: at.Format(time.RFC3339Nano), Key: "k", Status: 403}
	// two alike, the earlier reply arriving second: one record, owed from the earlier
	ul.appendRefusal(rec, at.Add(time.Second))
	ul.appendRefusal(rec, at)
	ul.aggMu.Lock()
	for _, h := range ul.agg {
		h.since = time.Now().Add(time.Hour) // held until the flush below
	}
	ul.aggMu.Unlock()
	f.clock.Advance(time.Minute)
	f.reaches(at)
	if !ul.Flush(5 * time.Second) {
		t.Fatal("flush")
	}
	f.reaches(f.clock.Now())
}

// A stream owes nothing while its answer is still coming, so a long reply does not hold the
// watermark back; from the chunk that ends the answer until its record is queued it does.
func TestGatewayWatermarkAndAStream(t *testing.T) {
	steps, stop := make(chan struct{}), make(chan struct{})
	f := newFixtureOpts(t, patient)
	// a failed check leaves the upstream mid-stream: let it go, or closing its server waits for ever
	t.Cleanup(func() { close(stop) })
	f.up1.set(func(w http.ResponseWriter, r *http.Request, _ map[string]any) {
		w.Header().Set("Content-Type", "text/event-stream")
		send := func(s string) {
			_, _ = io.WriteString(w, "data: "+s+"\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-steps:
			case <-stop:
			case <-r.Context().Done():
			}
		}
		send(`{"choices":[{"index":0,"delta":{"content":"a"}}]}`)
		send(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`)
		send(`[DONE]`)
	})
	f.up2.set(f.up1.handler)
	req, err := http.NewRequest("POST", f.gw.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"chat-a","stream":true,"messages":[{"role":"user","content":"synthetic"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+agentKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	lines := bufio.NewScanner(resp.Body)
	until := func(part string) {
		t.Helper()
		for lines.Scan() {
			if strings.Contains(lines.Text(), part) {
				return
			}
		}
		t.Fatalf("the stream ended before %q: %v", part, lines.Err())
	}
	until(`"a"`)
	f.clock.Advance(time.Minute)
	f.reaches(f.clock.Now()) // the answer is still coming
	at := f.clock.Now()
	step := func() {
		t.Helper()
		select {
		case steps <- struct{}{}:
		case <-time.After(5 * time.Second):
			t.Fatal("the upstream is not waiting for the next step")
		}
	}
	step()
	until(`"finish_reason":"stop"`)
	f.clock.Advance(time.Minute)
	f.reaches(at) // the caller may have the whole answer, and there is no record yet
	close(steps)
	until(`[DONE]`)
	f.reaches(f.clock.Now())
	if len(f.records()) != 1 {
		t.Fatalf("records %v", f.records())
	}
}

// A stream that ends with nothing in it is still the gateway's to retry: it marks nothing, so the
// next deployment's answer, however long it takes, does not hold the watermark back.
func TestGatewayWatermarkAndAnEmptyStreamThatIsRetried(t *testing.T) {
	f := newFixtureOpts(t, patient)
	release := make(chan struct{})
	var released sync.Once
	let := func() { released.Do(func() { close(release) }) }
	t.Cleanup(let) // a failed check must not leave the upstream held
	var mu sync.Mutex
	calls := 0
	h := func(w http.ResponseWriter, r *http.Request, _ map[string]any) {
		mu.Lock()
		calls++
		first := calls == 1
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		if !first {
			w.(http.Flusher).Flush()
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			_, _ = io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"}}]}\n\n")
		}
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}
	f.up1.set(h)
	f.up2.set(h)
	done := make(chan reply, 1)
	go func() {
		done <- f.do("POST", "/v1/chat/completions", agentKey, chatBody("chat-a", "stream", true))
	}()
	for end := time.Now().Add(time.Second); ; time.Sleep(5 * time.Millisecond) {
		mu.Lock()
		n := calls
		mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("%d upstream calls, want the retry", n)
		}
	}
	f.clock.Advance(time.Minute)
	f.reaches(f.clock.Now())
	let()
	if r := <-done; r.status != 200 || len(f.up3.calls()) != 0 {
		t.Fatalf("chat: %d %s, fallback calls %d", r.status, r.body, len(f.up3.calls()))
	}
}

// A reply that is not a stream is marked at its header, before the caller can have any of it; a
// stream's header marks nothing. The Messages route's writer is looked through.
func TestGatewayAnswerMark(t *testing.T) {
	clock := newClock()
	for ct, want := range map[string]bool{"application/json": true, "text/event-stream": false} {
		dw := newDeadlineWriter(httptest.NewRecorder(), time.Second)
		dw.mark = &answerMark{now: clock.Now}
		dw.Header().Set("Content-Type", ct)
		dw.WriteHeader(200)
		if _, got := dw.mark.at(); got != want {
			t.Errorf("%s: marked %v, want %v", ct, got, want)
		}
		if deadlineWriterOf(newMessagesWriter(dw)) != dw {
			t.Error("the Messages writer hides the deadline writer")
		}
	}
}

func TestGatewayWithoutAUsageLogReportsNoWatermark(t *testing.T) {
	f := newFixtureOpts(t, func(o *Options) { o.Usage = nil })
	if h := f.do("GET", "/healthz", "", nil).json(t); h["usage_written_through"] != nil {
		t.Fatalf("healthz %v", h)
	}
}

// A content-less stream is held back, but not past its bound: a finish chunk that goes out then
// is marked like any other.
func TestGatewayWatermarkAndAHeldFinishThatIsPassedOn(t *testing.T) {
	stop := make(chan struct{})
	f := newFixtureOpts(t, patient)
	t.Cleanup(func() { close(stop) })
	h := func(w http.ResponseWriter, r *http.Request, _ map[string]any) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"pad":"`+
			strings.Repeat("x", maxHeldBytes)+"\"}\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	}
	f.up1.set(h)
	f.up2.set(h)
	req, err := http.NewRequest("POST", f.gw.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"chat-a","stream":true,"messages":[{"role":"user","content":"synthetic"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+agentKey)
	at := f.clock.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || !strings.Contains(line, `"finish_reason":"stop"`) {
		t.Fatalf("the finish was not passed on: %d bytes, %v", len(line), err)
	}
	f.clock.Advance(time.Minute)
	f.reaches(at)
}
