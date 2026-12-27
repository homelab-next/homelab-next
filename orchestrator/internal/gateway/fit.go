// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"math"
)

// Deployments of one role may serve different context windows, and a backend refuses a request
// that does not fit with a 4xx, which goes back to the caller: so a deployment that declares a
// window too small for the request is passed over while another can take it.

// fitBytesPerToken is the input estimate used to choose a deployment. It is lower than the 4 of
// ADR-0038 R16, so it counts more tokens: logs and code run below 4 bytes a token, and passing
// over a deployment that would have fitted costs less than sending one a request it refuses.
const fitBytesPerToken = 3

// usageBytesPerToken is R16's estimate, the likelier one: a passed-over deployment that the
// request fits at this rate is still a failover target.
const usageBytesPerToken = 4

// contextNeed is the window the request asks for: its input, estimated from the body's size at
// bytesPerToken, plus the output it asks for. An embedding request asks for none: its body is a
// batch, and a window bounds each input of it.
func (cl *call) contextNeed(bytesPerToken int) int {
	if cl.kind == "embedding" {
		return 0
	}
	var out int64
	for _, f := range []string{"max_completion_tokens", "max_tokens"} {
		var v int64
		if raw, ok := cl.body[f]; ok && json.Unmarshal(raw, &v) == nil && v > out {
			out = v
		}
	}
	in := (cl.bodyBytes + bytesPerToken - 1) / bytesPerToken
	return in + int(min(out, maxEstimate))
}

// contextFloor is the smallest declared window a deployment of role may have and still be sent a
// request that needs need: need itself, or, when no deployment of the role reaches that, the
// largest there is, whose own answer then tells the caller. A deployment that declares no window
// counts as large enough for anything.
func contextFloor(role *Role, need int) int {
	largest := 0
	for _, d := range nonNil(role) {
		if d.MaxContextTokens == 0 {
			largest = math.MaxInt
		}
		largest = max(largest, d.MaxContextTokens)
	}
	return min(need, largest)
}

// tooSmall: the deployment declares a window below floor.
func (d *Deployment) tooSmall(floor int) bool {
	return d.MaxContextTokens > 0 && d.MaxContextTokens < floor
}

// windowEndsBefore: the smallest window declared for role leaves the reply fewer than n tokens
// beside the request's input. An output limit of n would then bound nothing there, and a backend
// may refuse a request whose input and limit do not fit its window together.
func (cl *call) windowEndsBefore(role *Role, n int64) bool {
	window := math.MaxInt
	if role.MaxContextTokens != nil {
		window = *role.MaxContextTokens
	}
	for _, d := range nonNil(role) {
		if d.MaxContextTokens > 0 {
			window = min(window, d.MaxContextTokens)
		}
	}
	return n > int64(window-cl.contextNeed(fitBytesPerToken))
}
