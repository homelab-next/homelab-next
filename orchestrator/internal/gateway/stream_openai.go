// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// openAIStream is the state of one relayed OpenAI-compatible stream.
type openAIStream struct {
	cl           *call
	usage        tokenUsage
	haveUsage    bool
	contentBytes int
	content      bool         // some choice carried content, a tool call, reasoning or the like
	finish       string       // the last finish_reason
	answered     bool         // some choice carried answer text or a tool call (not reasoning alone)
	cut          bool         // some choice stopped at its output limit
	open         map[int]bool // choices seen and not yet finished
	failed       bool         // the last chunk reports an error
	want         string       // the model every chunk must name (CheckReplyModel), else ""
	mismatch     bool         // the last chunk names another; foundModel is what it named
	foundModel   string
	tools        streamTools
	names        streamNames // wrap-up only
}

// chunk rewrites one upstream chunk: model is the role alias. keep is false for the usage-only
// chunk the gateway asked for on the caller's behalf (ADR-0038 d4); ok is false for a chunk that is not
// a JSON object, which the gateway cannot rewrite and so never forwards.
func (st *openAIStream) chunk(data string) (out []byte, keep, ok bool) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(data), &obj); err != nil || obj == nil {
		return nil, false, false
	}
	st.failed = filled(obj["error"])
	// an error event keeps its own reason; a chunk that names another model is read no further,
	// so that none of its content or usage is counted. obj holds only the last of a repeated key,
	// so the check reads the chunk's bytes
	if st.want != "" && !st.failed {
		raw := []byte(data)
		vals, _, _ := topLevel(raw, "model")
		if found, same := namesModel(raw, vals["model"], st.want); !same {
			st.mismatch, st.foundModel = true, found
			return nil, false, true
		}
	}
	obj["model"] = mustJSON(st.cl.alias)
	var choices []struct {
		Index  int                        `json:"index"`
		Delta  map[string]json.RawMessage `json:"delta"`
		Text   json.RawMessage            `json:"text"`
		Finish string                     `json:"finish_reason"`
	}
	_ = json.Unmarshal(obj["choices"], &choices)
	for _, c := range choices {
		var text string
		if json.Unmarshal(c.Delta["content"], &text) == nil {
			st.contentBytes += len(text)
		}
		// every delta field but the role is part of an answer (content, tool_calls,
		// reasoning_content, refusal, audio and whatever a backend adds)
		for k, v := range c.Delta {
			st.content = st.content || (k != "role" && filled(v))
		}
		st.content = st.content || filled(c.Text)
		if st.cl.run != nil { // only a bound call's record says how many
			st.tools.add(c.Index, c.Delta)
			if st.cl.wrapping() {
				st.names.add(c.Index, c.Delta)
			}
		}
		st.answered = st.answered || hasAnswer(c.Delta) || filled(c.Text)
		st.cut = st.cut || c.Finish == "length"
		switch c.Finish {
		case "":
			if st.open == nil {
				st.open = map[int]bool{}
			}
			st.open[c.Index] = true
		case "error":
			st.failed = true
		default:
			st.finish = c.Finish
			delete(st.open, c.Index)
		}
	}
	if u, has := openAIUsage(obj["usage"]); has {
		st.usage, st.haveUsage = u, true
		if len(choices) == 0 && !st.cl.includeUsage {
			return nil, false, true
		}
	}
	return mustJSON(obj), true, true
}

// whole: every choice the stream began has said why it stopped.
func (st *openAIStream) whole() bool { return st.finish != "" && len(st.open) == 0 }

// relayOpenAIStream passes an SSE stream through, rewriting model in every chunk and flushing
// each. Nothing is sent before the first content (stream.go). secret is the upstream's key. With
// d.CheckReplyModel the stream ends, unread, at the first chunk that names another model.
func (s *Server) relayOpenAIStream(w http.ResponseWriter, resp *http.Response, cl *call, d *Deployment, at *attemptTimer, secret string) result {
	rd := newSSEReader(resp.Body)
	st := &openAIStream{cl: cl}
	if d.CheckReplyModel {
		st.want = d.Model
	}
	r := &relay{s: s, w: w, cl: cl}
	var (
		why        string
		done, gone bool
	)
	for !done && !gone && why == "" {
		ev, err := rd.next()
		if err != nil {
			switch {
			case !errors.Is(err, io.EOF):
				why = r.broke(err, at)
			case !st.whole():
				why = "the stream ended before it was complete"
			}
			done = why == ""
			continue
		}
		at.reset()
		if ev.data == "[DONE]" {
			done = true
			continue
		}
		data, keep, ok := st.chunk(ev.data)
		if st.mismatch && ev.event != "error" {
			if r.out == nil {
				// nothing reached the caller: whatever is held goes nowhere
				return wrongModel(st.foundModel)
			}
			why = reasonWrongModel
			continue
		}
		r.whole = r.whole || ok && st.whole()
		switch {
		case ev.event == "error" || (ok && st.failed):
			why = streamError(ev.data, secret)
		case !ok:
			why = "a chunk of the stream is not JSON"
		case !keep:
		case r.out == nil && !st.content:
			gone = !r.hold(data)
		default:
			gone = !r.send(data)
		}
	}
	if done && !st.content {
		why = emptyReason(st.finish, st.haveUsage)
	}
	u := st.usage
	if !st.haveUsage {
		u = estimateUsage(cl, st.contentBytes)
	}
	u.partial = !st.haveUsage || !st.whole()
	cl.emitted, cl.names = st.tools.n, st.names.taken()
	res := r.end(why, gone || at.callerGone(), u)
	if why == reasonWrongModel {
		res.wrongModel, res.foundModel = true, st.foundModel
	}
	res.toolCalls = st.tools.n
	if st.cut {
		res.lengthStop = lengthStop("length", st.answered)
	}
	return res
}
