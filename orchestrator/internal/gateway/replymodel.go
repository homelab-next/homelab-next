// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"strconv"
)

// check_reply_model: a backend that names the model it really runs in every reply (llama-server
// puts its --alias there, whatever the request names) is failed when that is not the
// deployment's configured model. The refused attempt is charged like any discarded reply
// (route.go) and rests no deployment.

const (
	// reasonWrongModel is why such an attempt failed. It goes to the usage record when the
	// stream had already reached the caller, so it names no model.
	reasonWrongModel = "a reply did not name the deployment's model"

	// maxLoggedModel bounds the upstream's model value in the log line.
	maxLoggedModel = 160
)

// namesModel: every one of the reply's top-level model values (spans, from topLevel) is the
// string want, byte for byte, and there is at least one. found is the first that is not (a string's
// value, else the JSON as written), cut short, or "" for none at all.
func namesModel(data []byte, spans []span, want string) (found string, same bool) {
	for _, sp := range spans {
		raw := data[sp.start:sp.end]
		var got string
		if json.Unmarshal(raw, &got) != nil || got != want {
			if raw[0] != '"' { // not a string: the log shows it as it was written
				got = string(raw[:min(len(raw), 2*maxLoggedModel)])
			}
			return clip(got, maxLoggedModel), false
		}
	}
	return "", len(spans) > 0
}

// wrongModel is the result of an attempt refused before anything of it reached the caller.
func wrongModel(found string) result {
	res := failed("%s", reasonWrongModel)
	res.wrongModel, res.foundModel = true, found
	return res
}

// refusedModel counts and logs one refused reply and names its deployment on the call's record.
// The log is the only place that says both names.
func (s *Server) refusedModel(cl *call, role *Role, d *Deployment, res result) {
	s.counters.wrongModel(role.alias, d.ID)
	cl.wrongModel = d.ID
	s.log.Warn("reply names another model", "request_id", cl.id, "role", role.alias, "deployment", d.ID,
		"configured", d.Model, "found", strconv.Quote(res.foundModel))
}
