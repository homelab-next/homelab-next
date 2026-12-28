// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"go.yaml.in/yaml/v3"
)

// A profile's own time limit, max_runtime_s: the run's deadline under the name and meaning it has
// in budgets (ADR-0047), for a profile that wants one without token budgets. It only shortens the
// controller's job deadline, so that one short job does not hold a slot for as long as a site's
// longest may.

// RuntimeLimit is a top-level max_runtime_s, in seconds.
type RuntimeLimit int64

// UnmarshalYAML accepts a whole number from 1 to maxRuntimeS, so the refusal reads as a sentence.
func (l *RuntimeLimit) UnmarshalYAML(n *yaml.Node) error {
	v, err := strconv.ParseInt(n.Value, 10, 64)
	if n.Kind != yaml.ScalarNode || n.ShortTag() != "!!int" || err != nil || v < 1 || v > maxRuntimeS {
		return fmt.Errorf("line %d: max_runtime_s must be a whole number of seconds from 1 to %d", n.Line, maxRuntimeS)
	}
	*l = RuntimeLimit(v)
	return nil
}

// RuntimeBound is the smaller of the profile's max_runtime_s and its budgets'; false with neither.
func (p Profile) RuntimeBound() (time.Duration, bool) {
	var s int64
	if p.Budgets != nil {
		s = p.Budgets.MaxRuntimeS
	}
	if p.MaxRuntimeS != nil && (s == 0 || int64(*p.MaxRuntimeS) < s) {
		s = int64(*p.MaxRuntimeS)
	}
	return time.Duration(s) * time.Second, s > 0
}

// WithinRuntime is p as a run under the controller's job deadline carries it: with max_runtime_s
// set, its budgets' runtime (which the run's token and prompt name) is no more than the run has.
// Without the key it is p itself.
func (p *Profile) WithinRuntime(controller time.Duration) *Profile {
	if p.MaxRuntimeS == nil || p.Budgets == nil {
		return p
	}
	own, _ := p.RuntimeBound()
	// rounded up: a token's runtime is at least one second
	seconds := int64((min(own, controller) + time.Second - 1) / time.Second)
	out := *p
	out.Budgets = p.Budgets.clone()
	out.Budgets.MaxRuntimeS = seconds
	return &out
}

// runtimeLimitError is the cancel cause of a job the profile's max_runtime_s ended.
type runtimeLimitError int64

func (e runtimeLimitError) Error() string {
	return fmt.Sprintf("the profile's max_runtime_s of %d seconds", int64(e))
}

// RuntimeCause is the cause to put on a job's deadline: non-nil when the profile's max_runtime_s
// is what ends it: under the controller's deadline and not over the budgets' runtime.
func (p Profile) RuntimeCause(controller time.Duration) error {
	if p.MaxRuntimeS == nil {
		return nil
	}
	own := time.Duration(*p.MaxRuntimeS) * time.Second
	if bound, _ := p.RuntimeBound(); own >= controller || own > bound {
		return nil
	}
	return runtimeLimitError(*p.MaxRuntimeS)
}

// NameRuntimeLimit is a failed job's reason, naming the profile's limit when that ended ctx.
func NameRuntimeLimit(ctx context.Context, reason string) string {
	var e runtimeLimitError
	if errors.As(context.Cause(ctx), &e) {
		return e.Error() + ": " + reason
	}
	return reason
}

// RuntimeNotes are one line per profile whose max_runtime_s is longer than the controller's job
// deadline: accepted, and without effect past it.
func RuntimeNotes(profiles []*Profile, controller time.Duration) []string {
	var out []string
	for _, p := range profiles {
		if p.MaxRuntimeS != nil && time.Duration(*p.MaxRuntimeS)*time.Second > controller {
			out = append(out, fmt.Sprintf("profile %s: max_runtime_s %d is longer than the controller's job limit of %d seconds, which still holds",
				p.AgentKey, *p.MaxRuntimeS, int64(controller/time.Second)))
		}
	}
	return out
}
