// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// Without the run pack the session spec, the grants file and every rendered unit file (the polkit
// rule among them) are byte for byte what they were before it.
func TestRunPack_WithoutTheSettingTheSpecTheGrantsFileAndTheUnitsAreUnchanged(t *testing.T) {
	var out bytes.Buffer
	s := session()
	s.Servers = map[string]runner.Server{"notes": notes()}
	s.Trace = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01" // unset, it is random
	sp, err := newRunner(t, nil).buildSpec(s, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := json.Marshal(sp)
	if err != nil {
		t.Fatal(err)
	}
	grants, _, err := buildGrants(s)
	if err != nil {
		t.Fatal(err)
	}
	files, err := RenderUnits(renderCfg(), []UnitProfile{
		{Slug: "triage", Revision: "0123456789ab", Real: map[string]runner.Server{"notes": notes()}, Shadow: map[string]runner.Server{"notes": notes()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	out.Write(spec)
	out.WriteString("\n--- grants\n")
	out.Write(grants)
	for _, p := range slices.Sorted(maps.Keys(files)) {
		out.WriteString("\n--- " + p + "\n")
		out.Write(files[p].Data)
	}
	// the test's gateway address and run id are named, not repeated, in the golden file
	text := strings.NewReplacer(s.Trace, "TRACE", testGatewayURL, "GATEWAY-URL", gatewayAddr.String(), "GATEWAY-ADDR", s.RunID, "RUN-ID").Replace(out.String())
	if os.Getenv("PRINT_GOLDEN") != "" {
		t.Logf("GOLDEN:%s:", base64.StdEncoding.EncodeToString([]byte(text)))
		return
	}
	want, err := os.ReadFile(filepath.Join("testdata", "without_run_pack.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if text != string(want) {
		t.Errorf("changed:\n%s", text)
	}
}
