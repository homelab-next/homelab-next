// SPDX-License-Identifier: Apache-2.0

package backends

import (
	"context"
	"errors"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// A failure the records show as a spent budget becomes one; a session the job's own end stopped
// (a cancel, the deadline, a shutdown) is judged as before, and so is a success.
func TestSpentRefusalLeavesAnEndedJobAlone(t *testing.T) {
	asked := 0
	spent := func(context.Context) bool { asked++; return true }
	failed := errors.New("failed")
	if err := spentRefusal(WithSpent(context.Background(), spent), failed); !errors.Is(err, runner.BudgetExhausted) {
		t.Fatalf("%v", err)
	}
	ctx, cancel := context.WithCancel(WithSpent(context.Background(), spent))
	cancel()
	if err := spentRefusal(ctx, failed); err != failed || asked != 1 {
		t.Fatalf("%v, asked %d times", err, asked)
	}
	if err := spentRefusal(WithSpent(context.Background(), spent), nil); err != nil || asked != 1 {
		t.Fatalf("%v", err)
	}
}
