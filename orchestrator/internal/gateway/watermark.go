// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// The watermark, GET /healthz usage_written_through: every call whose reply was complete before
// that time has its record readable by GET /v1/usage. A launcher reads it to know whether the
// absence of a record means anything (ADR-0051 decisions 6 and 10).
//
// It is the present unless a record is owed: a call whose reply is being completed and is not yet
// queued, a record still queued for the writer, or a refusal still held for aggregation. It is
// then the time the oldest of those replies began to be complete. A call still being answered
// owes nothing yet, so a long reply does not hold the watermark back, whether streamed or not.

// answerMark is when one call's reply began to be complete: before the first byte of a reply
// that is not a stream, or before a stream's first chunk that ends the answer.
type answerMark struct {
	now func() time.Time
	ns  atomic.Int64 // 0: not yet
}

// stamp sets the mark, once: the first, earliest, time is the safe one.
func (m *answerMark) stamp() {
	if m != nil {
		m.ns.CompareAndSwap(0, m.now().UnixNano())
	}
}

// at is the mark, and false while the reply is not yet being completed.
func (m *answerMark) at() (time.Time, bool) {
	ns := m.ns.Load()
	if ns == 0 {
		return time.Time{}, false
	}
	return time.Unix(0, ns), true
}

// openCalls are the calls not yet queued for the usage log.
type openCalls struct {
	mu  sync.Mutex
	set map[*answerMark]struct{}
}

func (o *openCalls) add(m *answerMark) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.set == nil {
		o.set = map[*answerMark]struct{}{}
	}
	o.set[m] = struct{}{}
}

func (o *openCalls) remove(m *answerMark) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.set, m)
}

// earliest is the earliest mark of the open calls, or t when none is earlier.
func (o *openCalls) earliest(t time.Time) time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	for m := range o.set {
		if at, ok := m.at(); ok && at.Before(t) {
			t = at
		}
	}
	return t
}

// writtenThrough is the watermark. The open calls are read before the log's owed records: a call
// is queued before it leaves the open set, so it is always in one of the two.
func (s *Server) writtenThrough() time.Time {
	t := s.open.earliest(s.now())
	return s.usage.earliestOwed(t)
}

// deadlineWriterOf is the deadlineWriter under w, or nil.
func deadlineWriterOf(w http.ResponseWriter) *deadlineWriter {
	for {
		switch v := w.(type) {
		case *deadlineWriter:
			return v
		case *messagesWriter:
			w = v.inner
		default:
			return nil
		}
	}
}
