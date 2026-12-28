// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"context"
	"strings"
	"testing"
	"time"
)

func decodeTimeLimit(t *testing.T, extra string) (Profile, error) {
	t.Helper()
	return decodeProfile([]byte("agent_key: example-triage\n"+extra), nil)
}

const fullBudgets = "budgets: {max_input_tokens: 1000, max_output_tokens: 500, max_runtime_s: 600, max_tool_calls: 10}\n"

func TestAProfilesTimeLimitIsAWholeNumberOfSecondsFromOne(t *testing.T) {
	for _, v := range []string{"0", "-5", "1.5", "900.0", "soon", "\"900\"", "1000000001", "99999999999999999999", "[900]"} {
		_, err := decodeTimeLimit(t, "max_runtime_s: "+v+"\n")
		if err == nil || !strings.Contains(err.Error(), "max_runtime_s must be a whole number of seconds from 1 to 1000000000") {
			t.Errorf("max_runtime_s: %s: %v", v, err)
		}
	}
	p, err := decodeTimeLimit(t, "max_runtime_s: 900\n")
	if err != nil || p.MaxRuntimeS == nil || *p.MaxRuntimeS != 900 {
		t.Fatalf("%v %v", p.MaxRuntimeS, err)
	}
}

func TestWithoutTheKeyTheProfileIsUnchanged(t *testing.T) {
	p, err := decodeTimeLimit(t, fullBudgets)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.WithinRuntime(time.Minute); got != &p || got.Budgets.MaxRuntimeS != 600 {
		t.Fatalf("%+v", got.Budgets)
	}
	if d, ok := p.RuntimeBound(); !ok || d != 600*time.Second {
		t.Fatalf("%s %v", d, ok)
	}
	if err := p.RuntimeCause(time.Hour); err != nil {
		t.Fatal(err)
	}
	bare, err := decodeTimeLimit(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bare.RuntimeBound(); ok {
		t.Fatal("a profile with no limit has a bound")
	}
}

func TestTheSmallestLimitHolds(t *testing.T) {
	for _, c := range []struct {
		name, extra string
		controller  time.Duration
		bound       time.Duration
		budget      int64 // budgets.max_runtime_s within the controller's limit; 0: no budgets
		named       bool  // whether the profile's own key is what ends a job
	}{
		{"shorter than the controller's", "max_runtime_s: 900\n", time.Hour, 900 * time.Second, 0, true},
		{"longer than the controller's", "max_runtime_s: 7200\n", time.Hour, 7200 * time.Second, 0, false},
		{"the controller's own", "max_runtime_s: 3600\n", time.Hour, time.Hour, 0, false},
		{"shorter than the budgets'", "max_runtime_s: 300\n" + fullBudgets, time.Hour, 300 * time.Second, 300, true},
		{"longer than the budgets'", "max_runtime_s: 900\n" + fullBudgets, time.Hour, 600 * time.Second, 600, false},
		{"the controller's under both", "max_runtime_s: 900\n" + fullBudgets, time.Minute, 600 * time.Second, 60, false},
	} {
		p, err := decodeTimeLimit(t, c.extra)
		if err != nil {
			t.Fatal(err)
		}
		if d, ok := p.RuntimeBound(); !ok || d != c.bound {
			t.Errorf("%s: bound %s, want %s", c.name, d, c.bound)
		}
		if got := p.WithinRuntime(c.controller); c.budget != 0 && got.Budgets.MaxRuntimeS != c.budget {
			t.Errorf("%s: budget %d, want %d", c.name, got.Budgets.MaxRuntimeS, c.budget)
		}
		if p.Budgets != nil && p.Budgets.MaxRuntimeS != 600 {
			t.Errorf("%s: the registry's profile was changed", c.name)
		}
		if err := p.RuntimeCause(c.controller); (err != nil) != c.named {
			t.Errorf("%s: cause %v, want one: %v", c.name, err, c.named)
		}
	}
}

func TestTheReasonNamesTheProfilesLimit(t *testing.T) {
	ctx, cancel := context.WithTimeoutCause(context.Background(), 0, runtimeLimitError(900))
	defer cancel()
	if got := NameRuntimeLimit(ctx, "why"); got != "the profile's max_runtime_s of 900 seconds: why" {
		t.Fatal(got)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 0)
	defer cancel()
	if got := NameRuntimeLimit(ctx, "why"); got != "why" {
		t.Fatal(got)
	}
}

func TestALimitLongerThanTheControllersIsNoted(t *testing.T) {
	long, _ := decodeTimeLimit(t, "max_runtime_s: 7200\n")
	short, _ := decodeTimeLimit(t, "max_runtime_s: 900\n")
	budgetsOnly, _ := decodeTimeLimit(t, fullBudgets)
	got := RuntimeNotes([]*Profile{&long, &short, &budgetsOnly}, time.Hour)
	want := "profile example-triage: max_runtime_s 7200 is longer than the controller's job limit of 3600 seconds, which still holds"
	if len(got) != 1 || got[0] != want {
		t.Fatalf("%q", got)
	}
	if got := RuntimeNotes([]*Profile{&budgetsOnly}, time.Minute); got != nil {
		t.Fatalf("%q", got)
	}
}
