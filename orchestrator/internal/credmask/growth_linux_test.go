// SPDX-License-Identifier: Apache-2.0

//go:build linux

package credmask

import (
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// hostile holds, per pattern, text that makes it start over and over, or run on without its end.
var hostile = map[string]string{
	"become-environment-quoted": "'echo BECOME-SUCCESS-abc ; A=cd (",
	"become-environment":        "echo BECOME-SUCCESS-abc ; cd 0(",
	"become-hex":                "password=[)",
	"private-key-block":         "-----BEGIN " + "PRIVATE KEY-----\n",
	"jwt":                       "eyJ-",
	"aws-access-key-id":         "AKIA-",
	"github-token":              "ghp_-",
	"slack-token":               "xox" + "b-.",
	"provider-api-key":          "sk-",
	"authorization-header":      "authorization: basic ",
	"bearer-token":              "bearer ",
	"url-password":              "a.",
	"named-value-double-quoted": `password="\\`,
	"named-value-single-quoted": "password='",
	"named-value-bare":          "token=",
	"shell-assignment":          "A_KEY='",
}

// The shortest length measured.  Go's regexp reads a text of less than 256*1024 / (instructions of the
// pattern) bytes with its backtracker, several times faster per byte than what it reads a longer one
// with.  With the two lengths on either side of that, a linear pattern looks quadratic in every round:
// url-password (18 instructions) did at 10,000 and 40,000 bytes on a machine that needs 5ms for the
// first.  This length is above the limit of every pattern of 7 instructions or more.
const shortest = 40_000

// Four times the text takes about 4 times the time when a pattern is linear, 16 when quadratic. A
// ratio, not seconds, and of processor time: on a busy machine the wall clock also counts the waiting.
func TestTimeGrowsWithTheLengthNotItsSquare(t *testing.T) {
	runtime.LockOSThread() // the thread whose processor time is read
	defer runtime.UnlockOSThread()
	used := func() time.Duration {
		var u syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_THREAD, &u); err != nil {
			t.Fatal(err)
		}
		return time.Duration(u.Utime.Nano() + u.Stime.Nano())
	}
	m := mustMasker(t)
	if len(hostile) != len(m.patterns) {
		t.Fatalf("%d hostile texts for %d patterns", len(hostile), len(m.patterns))
	}
	for _, p := range m.patterns {
		unit, ok := hostile[p.id]
		if !ok {
			t.Fatalf("no hostile text for %s", p.id)
		}
		took := func(size int) time.Duration {
			text := strings.Repeat(unit, size/len(unit)+1)[:size]
			start := used()
			p.matches(text)
			return used() - start
		}
		// a length this pattern needs some milliseconds for, so that the clock measures the pattern
		size := shortest
		short := min(took(size), took(size), took(size))
		for short < 5*time.Millisecond && size < 1_600_000 {
			size *= 2
			short = min(took(size), took(size), took(size))
		}
		// A shared machine is slower for some milliseconds at a time, and then only one of the two lengths
		// is measured slow.  So both are measured again, side by side: a quadratic pattern fails every round.
		long := took(4 * size)
		for round := 1; long >= 9*max(short, 5*time.Millisecond) && round < 8; round++ {
			short = min(took(size), took(size), took(size))
			long = min(took(4*size), took(4*size))
		}
		if long >= 9*max(short, 5*time.Millisecond) {
			t.Errorf("%s: %d bytes %v, %d bytes %v", p.id, size, short, 4*size, long)
		}
	}
}
