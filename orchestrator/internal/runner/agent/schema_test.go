// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
)

// shape checks doc against schema's closed shape: every key is a declared property, every
// required key is present, a const or enum holds, and a nested object or array of objects is
// checked the same way. It is the subset of JSON Schema the runner's two documents use (refs to
// the common slug are left to the patterns the builders check themselves).
func shape(t *testing.T, at string, schema map[string]any, doc any) {
	t.Helper()
	if c, ok := schema["const"]; ok && fmt.Sprint(c) != fmt.Sprint(doc) {
		t.Errorf("%s = %v, want the const %v", at, doc, c)
	}
	if e, ok := schema["enum"].([]any); ok && !slices.ContainsFunc(e, func(v any) bool { return fmt.Sprint(v) == fmt.Sprint(doc) }) {
		t.Errorf("%s = %v, not one of %v", at, doc, e)
	}
	if p, ok := schema["pattern"].(string); ok {
		// Go's regexp has no lookahead: drop the schemas' "no trailing newline" guard and leave
		// the patterns with another lookahead (the trace's) to the builder's own check
		if p = strings.ReplaceAll(p, `$(?!\n)`, `$`); !strings.Contains(p, "(?!") {
			// a construct Go's regexp lacks does not compile: the builder's own check covers it
			if re, err := regexp.Compile(p); err == nil && !matches(re, doc) {
				t.Errorf("%s = %v does not match %s", at, doc, p)
			}
		}
	}
	switch d := doc.(type) {
	case map[string]any:
		props, _ := schema["properties"].(map[string]any)
		for k, v := range d {
			sub, ok := props[k].(map[string]any)
			if !ok {
				if extra, ok := schema["additionalProperties"].(map[string]any); ok {
					shape(t, at+"."+k, extra, v)
					continue
				}
				if schema["additionalProperties"] == false {
					t.Errorf("%s.%s is not a property of the schema", at, k)
				}
				continue
			}
			shape(t, at+"."+k, sub, v)
		}
		req, _ := schema["required"].([]any)
		for _, k := range req {
			if _, ok := d[k.(string)]; !ok {
				t.Errorf("%s lacks the required %s", at, k)
			}
		}
	case []any:
		if items, ok := schema["items"].(map[string]any); ok {
			for i, v := range d {
				shape(t, fmt.Sprintf("%s[%d]", at, i), items, v)
			}
		}
	}
}

func matches(re *regexp.Regexp, v any) bool {
	s, ok := v.(string)
	return ok && re.MatchString(s)
}

func loadSchema(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "schemas", "runner", name))
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

type tokens struct{}

func (tokens) RunToken(_, name string) ([]byte, error) { return []byte("value-of-" + name), nil }

// The spec and the grants file the runner writes are the contract's documents
// (schemas/runner/session.schema.json and grants.schema.json), with every optional part set.
func TestSpecAndGrants_MatchTheirSchemas(t *testing.T) {
	r := newRunner(t, func(c *Config) { c.Tokens = tokens{} })
	s := session()
	s.Trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	s.RunTokens = []string{runner.RunTokenGateway, runner.RunTokenBroker}
	s.Budgets = runner.Budgets{InputTokens: 10, OutputTokens: 5, ToolCalls: 3, CostUSD: 0.5}
	s.Limits = runner.Limits{Timeout: time.Minute, StallTimeout: 5 * time.Second, MaxTurns: 4, Liveness: "progress"}
	s.Servers = map[string]runner.Server{
		"notes": {Kind: "notes", Command: "/usr/bin/notes-mcp", Args: []string{"--ro"}, Env: map[string]string{"NOTES_ROOT": "/srv/notes"}},
	}
	sp, err := r.buildSpec(s, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(sp)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	shape(t, "spec", loadSchema(t, "session.schema.json"), doc)
	if b, ok := doc["budgets"].(map[string]any); !ok || len(b) != 4 {
		t.Errorf("budgets = %v", doc["budgets"])
	}
	if !strings.Contains(string(raw), `"run_tokens":{"broker":"run-token-broker","gateway":"run-token-gateway"}`) {
		t.Errorf("spec = %s", raw)
	}
	g, pin, err := buildGrants(s)
	if err != nil {
		t.Fatal(err)
	}
	var gdoc map[string]any
	if err := json.Unmarshal(g, &gdoc); err != nil {
		t.Fatal(err)
	}
	shape(t, "grants", loadSchema(t, "grants.schema.json"), gdoc)
	if !strings.HasPrefix(pin, "sha256:") || len(pin) != 71 {
		t.Errorf("pin = %q", pin)
	}
}

// runner.NoTools is a profile saying it has no tools: the spec then carries no toolset (and no
// server), which the contract allows and the runtime's body reads as none; beside any other
// entry it is refused, so a profile cannot mean both.
func TestBuildSpec_NoTools(t *testing.T) {
	r := newRunner(t, nil)
	s := session()
	s.Toolsets = []string{runner.NoTools}
	sp, err := r.buildSpec(s, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(sp)
	if !strings.Contains(string(raw), `"toolsets":[]`) || strings.Contains(string(raw), runner.NoTools) {
		t.Errorf("spec = %s", raw)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	shape(t, "spec", loadSchema(t, "session.schema.json"), doc)
	s.Toolsets = []string{runner.NoTools, "notes"}
	if _, err := r.buildSpec(s, time.Minute); err == nil {
		t.Error("no-tools beside a toolset was accepted")
	}
	s.Toolsets = []string{runner.NoTools}
	s.Servers = map[string]runner.Server{"notes": {Kind: "notes", Command: "/usr/bin/notes-mcp"}}
	if _, err := r.buildSpec(s, time.Minute); err == nil {
		t.Error("no-tools beside a server was accepted")
	}
}
