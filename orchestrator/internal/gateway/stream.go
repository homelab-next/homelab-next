// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// What both stream relays share. A stream is only passed on once it holds something of an answer:
// until then nothing has reached the caller, so a stream that ends, breaks or reports an error is
// a failed attempt and the next deployment is tried. After that the reply cannot be moved to
// another deployment, so the caller is sent an error event and the call is recorded as failed.

const (
	// maxHeldBytes bounds the content-less chunks held back before the first content. A stream
	// that sends more of them than this is passed on as it is (it is alive, not empty).
	maxHeldBytes = 1 << 20

	// maxHold bounds how long a stream that keeps sending content-less chunks (progress while it
	// reads a long prompt) is held: a caller that watches for silence must see them well before it
	// gives up (the agent runtime does after 180 s). Past it the chunks are passed on, and a later
	// failure is one after the commit: an error event, no other deployment.
	maxHold = time.Minute

	// codeStreamBroken is the error code of a stream that failed after part of it was sent: on
	// the error event the caller gets and on the usage record.
	codeStreamBroken = "upstream_stream_broken"

	// emptyStreamRest is how long a deployment rests after a stream with no answer: it is then
	// tried only after the role's other deployments that the request fits (the order is tryRole's). One is
	// enough: the next request would otherwise pay for the same failed try.
	emptyStreamRest = 2 * time.Minute
)

// relay is one stream on its way to the caller.
type relay struct {
	s    *Server
	w    http.ResponseWriter
	cl   *call
	out  *sseWriter // nil until something is sent: the caller has seen nothing
	ttft *time.Duration
	held [][]byte
	size int
	// whole: what is held or sent from here can complete the caller's answer
	whole bool
	// since is when the first chunk was held
	since time.Time
}

// hold keeps a chunk that carries no content yet; send passes on a chunk with everything held
// before it. Both report false when the caller can no longer be written to.
func (r *relay) hold(data []byte) bool {
	if len(r.held) == 0 {
		r.since = r.s.now()
	}
	r.held = append(r.held, data)
	r.size += len(data)
	return (r.size <= maxHeldBytes && r.s.now().Sub(r.since) < maxHold) || r.flush()
}

func (r *relay) send(data []byte) bool {
	r.held = append(r.held, data)
	return r.flush()
}

func (r *relay) flush() bool {
	if r.out == nil {
		r.cl.markServed(r.w)
		r.out = startSSE(r.w)
		d := r.s.now().Sub(r.cl.start)
		r.ttft = &d
	}
	// marked here, where bytes leave: a whole answer still held may be another deployment's to give
	if r.whole {
		r.cl.mark.stamp()
	}
	for _, d := range r.held {
		if r.out.send(d) != nil {
			return false
		}
	}
	r.held, r.size = nil, 0
	return true
}

// end is what the attempt did. why is "" for a whole reply, else why the upstream's stream is not
// one. callerGone: the failure is the caller's hanging up, which says nothing of the deployment.
func (r *relay) end(why string, callerGone bool, u tokenUsage) result {
	if why != "" && r.out == nil {
		res := failed("%s", why)
		res.emptyStream = !callerGone
		if callerGone && len(r.held) > 0 {
			// the caller left a stream that had begun: it is charged what was used, not the
			// whole reservation
			res.hungUp, res.usage = true, u
		}
		return res
	}
	res := result{answered: true, status: http.StatusOK, usage: u, ttft: r.ttft}
	// before the last of the reply goes out: the run's next call sees what this one spent
	r.cl.replying(u)
	if !callerGone {
		r.cl.mark.stamp() // the last of the reply follows: an error event, or [DONE]
	}
	switch {
	case callerGone:
	case why != "":
		res.broken = why
		_ = r.out.send(mustJSON(map[string]any{"error": map[string]any{
			"message": "the upstream stream failed before the reply was complete",
			"type":    "upstream_error", "code": codeStreamBroken}}))
	case r.flush():
		_ = r.out.done()
		res.ttft = r.ttft
	}
	return res
}

// broke is why reading an upstream stream failed, in the gateway's own words: the error itself can
// hold addresses, so it goes to the log and never to the usage record.
func (r *relay) broke(err error, at *attemptTimer) string {
	switch {
	case at.callerGone():
		return "the caller hung up"
	case at.ctx.Err() != nil:
		return "no event within the upstream timeout"
	}
	r.s.log.Warn("upstream stream broke", "request_id", r.cl.id, "err", err)
	switch {
	case errors.Is(err, bufio.ErrTooLong):
		return "an event of the stream is over the line limit"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "the connection closed mid-stream"
	}
	return "the connection failed mid-stream"
}

// streamError names the error an upstream reported inside its stream, bounded and scrubbed like
// the body of a refusal (upstream_error.go). secret is the upstream's key.
func streamError(data, secret string) string {
	return "the stream carried an error event: " + readUpstreamError(strings.NewReader(data)).excerpt(secret)
}

// filled: raw is a JSON value that says something (not absent, null, "", [] or {}).
func filled(raw json.RawMessage) bool {
	switch string(bytes.TrimSpace(raw)) {
	case "", "null", `""`, "[]", "{}":
		return false
	}
	return true
}

// emptyReason is why a stream that ended in order with no content is not an answer ("" when it
// is one): a model may answer with nothing, but then the stream says why it stopped and what it
// used. finish is the finish_reason, "" for none.
func emptyReason(finish string, haveUsage bool) string {
	switch {
	case finish == "":
		return "the stream ended with no content and no finish_reason"
	case haveUsage || finish == "length" || finish == "content_filter":
		return ""
	}
	return fmt.Sprintf("the stream ended with no content and no usage (finish_reason %q)", clip(finish, 32))
}

// resting: the deployment gave an empty stream a short while ago.
func (d *Deployment) resting(now time.Time) bool { return now.UnixNano() < d.restUntil.Load() }

// streamOutcome counts one attempt's stream failure and rests a deployment that gave an empty
// one. The rest ends by time only: a reply that was already on its way says nothing of the
// deployment's state now.
func (s *Server) streamOutcome(cl *call, role *Role, d *Deployment, res result) {
	switch {
	case res.emptyStream:
		s.counters.streamFailure(role.alias, d.ID, false)
		d.restUntil.Store(s.now().Add(emptyStreamRest).UnixNano())
		s.log.Warn("deployment resting: empty stream", "request_id", cl.id,
			"role", role.alias, "deployment", d.ID, "reason", res.reason, "rest", emptyStreamRest.String())
	case res.broken != "":
		s.counters.streamFailure(role.alias, d.ID, true)
		s.log.Warn("stream failed after content was sent", "request_id", cl.id,
			"deployment", d.ID, "reason", res.broken)
	}
}
