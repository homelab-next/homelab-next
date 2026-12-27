// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

// anthropicEvent is the part of a Messages stream event the translation reads.
type anthropicEvent struct {
	Type    string `json:"type"`
	Message struct {
		ID    string         `json:"id"`
		Usage anthropicUsage `json:"usage"`
	} `json:"message"`
	Delta struct {
		Type       string `json:"type"`
		Text       string `json:"text"`
		StopReason string `json:"stop_reason"`
	} `json:"delta"`
	ContentBlock struct {
		Type string `json:"type"`
		Name string `json:"name"`
	} `json:"content_block"`
	Usage *struct {
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

// relayAnthropicStream translates a Messages event stream into OpenAI chat.completion.chunk
// events. Nothing is sent before the first text or the stop reason (stream.go). secret is the
// upstream's key.
func (s *Server) relayAnthropicStream(w http.ResponseWriter, resp *http.Response, cl *call, at *attemptTimer, secret string) result {
	rd := newSSEReader(resp.Body)
	r := &relay{s: s, w: w, cl: cl}
	var (
		id               string
		created          int64
		usage            anthropicUsage
		haveUsage        bool
		lastUsage        bool // message_delta gave the output count
		contentBytes     int
		started, stopped bool // message_start and a stop_reason were read
		why              string
		done, gone       bool
		stopReason       string
		answered         bool
		toolNames        nameList
		toolUses         int
	)
	chunk := func(delta map[string]any, finish any) []byte {
		return mustJSON(map[string]any{"id": id, "object": "chat.completion.chunk", "created": created,
			"model": cl.alias, "choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": finish}}})
	}
	for !done && !gone && why == "" {
		raw, err := rd.next()
		if err != nil {
			switch {
			case !errors.Is(err, io.EOF):
				why = r.broke(err, at)
			case !started:
				why = "the stream ended before message_start"
			case !stopped:
				why = "the stream ended before it was complete"
			}
			done = why == ""
			continue
		}
		at.reset()
		var ev anthropicEvent
		if json.Unmarshal([]byte(raw.data), &ev) != nil {
			why = "an event of the stream is not JSON"
			continue
		}
		if ev.Type == "error" {
			why = streamError(raw.data, secret)
			continue
		}
		if !started && ev.Type != "message_start" {
			continue
		}
		switch ev.Type {
		case "message_start":
			started = true
			id, created = ev.Message.ID, s.now().Unix()
			usage, haveUsage = ev.Message.Usage, true
			gone = !r.hold(chunk(map[string]any{"role": "assistant", "content": ""}, nil))
		case "content_block_start":
			if ev.ContentBlock.Type == "tool_use" {
				toolUses++
				toolNames.append(ev.ContentBlock.Name)
			}
		case "content_block_delta":
			if ev.Delta.Type != "text_delta" || ev.Delta.Text == "" {
				continue
			}
			contentBytes += len(ev.Delta.Text)
			answered = answered || strings.TrimSpace(ev.Delta.Text) != ""
			gone = !r.send(chunk(map[string]any{"content": ev.Delta.Text}, nil))
		case "message_delta":
			if ev.Usage != nil {
				usage.OutputTokens, lastUsage = ev.Usage.OutputTokens, true
			}
			if ev.Delta.StopReason == "" {
				continue
			}
			stopped = true
			stopReason = ev.Delta.StopReason
			r.whole = true
			gone = !r.send(chunk(map[string]any{}, finishReason(ev.Delta.StopReason)))
		case "message_stop":
			done = true
			if r.out == nil {
				why = emptyReason("", haveUsage)
			} else if cl.includeUsage {
				gone = !r.send(mustJSON(map[string]any{"id": id, "object": "chat.completion.chunk",
					"created": created, "model": cl.alias, "choices": []any{}, "usage": openAIUsageObject(usage.tokens())}))
			}
		}
	}
	u := usage.tokens()
	if !haveUsage {
		u = estimateUsage(cl, contentBytes)
	}
	u.partial = !lastUsage || usage.InputTokens <= 0
	cl.emitted, cl.names = toolUses, toolNames.taken()
	res := r.end(why, gone || at.callerGone(), u)
	res.lengthStop = lengthStop(finishReason(stopReason), answered)
	res.toolCalls = toolUses
	return res
}
