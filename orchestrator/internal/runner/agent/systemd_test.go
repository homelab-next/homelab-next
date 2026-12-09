// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

func jobOf(id uint32) []any { return []any{id, dbus.ObjectPath("/org/freedesktop/systemd1/job/1")} }

// settled reports whether a watch that saw props (and, with seen, the unit active) ended.
func settled(props map[string]any, seen bool) bool {
	w := &unitWatch{props: map[string]dbus.Variant{}, seen: seen, ch: make(chan unitEnd, 1)}
	for k, v := range props {
		w.props[k] = dbus.MakeVariant(v)
	}
	(&systemdBus{}).settle(w)
	select {
	case <-w.ch:
		return true
	default:
		return false
	}
}

// The manager sends a change when the start job is queued, with the unit still inactive: only an
// inactive or failed state with no job, after the unit ran, is its end.
func TestSystemd_SettleWaitsForTheRealEnd(t *testing.T) {
	for name, c := range map[string]struct {
		props map[string]any
		ended bool
	}{
		"the start job's change": {map[string]any{"ActiveState": "inactive", "Job": jobOf(7)}, false},
		"inactive, never seen":   {map[string]any{"ActiveState": "inactive", "Job": jobOf(0)}, false},
		"inactive after a run":   {map[string]any{"ActiveState": "inactive", "Job": jobOf(0), "InvocationID": []byte{1}}, true},
		"failed after a run":     {map[string]any{"ActiveState": "failed", "Job": jobOf(0), "InvocationID": []byte{1}}, true},
		"active":                 {map[string]any{"ActiveState": "active", "Job": jobOf(0), "InvocationID": []byte{1}}, false},
		"a zero invocation":      {map[string]any{"ActiveState": "failed", "Job": jobOf(0), "InvocationID": []byte{0, 0}}, false},
	} {
		if got := settled(c.props, false); got != c.ended {
			t.Errorf("%s: ended %v, want %v", name, got, c.ended)
		}
	}
	if !settled(map[string]any{"ActiveState": "inactive", "Job": jobOf(0)}, true) {
		t.Error("an inactive unit seen active did not end")
	}
}

func TestSystemd_NamesAndVersions(t *testing.T) {
	want := dbus.ObjectPath("/org/freedesktop/systemd1/unit/hnx_2dagent_2dtriage_40" + runID + "_2eservice")
	if got := unitPath("hnx-agent-triage@" + runID + ".service"); got != want {
		t.Errorf("unitPath = %s", got)
	}
	for in, want := range map[string]int{"257": 257, "259.1": 259, "258 (258.2-1ubuntu1)": 258} {
		if got, err := parseSystemdVersion(in); err != nil || got != want {
			t.Errorf("parseSystemdVersion(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"v256", ""} {
		if _, err := parseSystemdVersion(in); err == nil {
			t.Errorf("parseSystemdVersion(%q) accepted it", in)
		}
	}
}
