// SPDX-License-Identifier: Apache-2.0

// Package gateway is the lab's LLM gateway (ADR-0038): role aliases in front of
// OpenAI-compatible and Anthropic backends, with per-key scope, per-request TLP admission,
// sliding-window limits, ordered failover, role fallbacks and a content-free usage log. The
// config shape is the gateway config contract v1.0 (gateway/gateway.json).
package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config is gateway/gateway.json. Every field but conformance_only is required (a null is
// spelled out); unknown keys are refused at every level.
type Config struct {
	Version         string           `json:"version"`
	Name            string           `json:"name"`
	AdminKeyEnv     string           `json:"admin_key_env"`
	Roles           map[string]*Role `json:"roles"`
	Keys            []*Key           `json:"keys"`
	TelemetryReader *TelemetryReader `json:"telemetry_reader"`
	// ConformanceOnly marks a config rendered with the renderer's test-only option (ADR-0038 d7): the
	// gateway serves it only when started with -conformance. The one optional key.
	ConformanceOnly bool `json:"conformance_only,omitempty"`
	// RunTokenKeys maps each kid to the environment variable holding its run token key
	// (ADR-0047 decision 5): two during a rotation. Absent: no key can be bound.
	RunTokenKeys map[string]string `json:"run_token_keys,omitempty"`
	// RunBindingRequiredFrom is the day (YYYY-MM-DD, from 00:00 UTC) on and after which an
	// optional key too is refused without a token (the controller's cutover).
	RunBindingRequiredFrom *string `json:"run_binding_required_from,omitempty"`

	// RunWrapUpTurns and RunWrapUpReserveTokens are the run budgets' wrap-up settings
	// (ADR-0047 decision 7): DefaultWrapUpTurns and DefaultWrapUpReserveTokens when absent.
	RunWrapUpTurns         *int `json:"run_wrap_up_turns,omitempty"`
	RunWrapUpReserveTokens *int `json:"run_wrap_up_reserve_tokens,omitempty"`
	// FleetStopKeyEnv is the variable holding the fleet stop key (ADR-0047 decision 11), which
	// may stop the gateway and read its stop, and nothing else. Absent: only the admin key may.
	FleetStopKeyEnv *string `json:"fleet_stop_key_env,omitempty"`

	// Honeytokens turns on the scan of cloud-bound bodies (ADR-0047 decision 10,
	// honeytoken.go). Absent: nothing is scanned.
	Honeytokens *HoneytokenConfig `json:"honeytokens,omitempty"`

	requiredFrom time.Time
}

// Role is one role alias.
type Role struct {
	Kind             string        `json:"kind"`
	MaxContextTokens *int          `json:"max_context_tokens"`
	TLPCeiling       string        `json:"tlp_ceiling"`
	LeavesLab        bool          `json:"leaves_lab"`
	Deployments      []*Deployment `json:"deployments"`
	Fallbacks        []string      `json:"fallbacks"`
	Limits           *RoleLimits   `json:"limits"`
	CostPer1KTokens  *float64      `json:"cost_per_1k_tokens"`

	alias   string
	ceiling Label

	tierOnce sync.Once
	tiers    []*tier
}

// Deployment is one backend serving a role.
type Deployment struct {
	ID        string  `json:"id"`
	Backend   string  `json:"backend"`
	Locality  string  `json:"locality"`
	Protocol  string  `json:"protocol"`
	BaseURL   string  `json:"base_url"`
	Model     string  `json:"model"`
	APIKeyEnv *string `json:"api_key_env"`
	// Priority is the deployment's tier: >= 1, lower first, equal values form one tier whose
	// members share the load. Absent (0): every deployment of the role is its own tier in list
	// order (strict failover). All or none per role (validate).
	Priority int `json:"priority,omitempty"`
	// MaxContextTokens is the context window this backend serves, when the site declares it: a
	// request that may not fit goes to another deployment first (fit.go). Absent (0): not declared.
	MaxContextTokens int `json:"max_context_tokens,omitempty"`
	// ThinkingBudget says this backend's engine reads thinking_budget_tokens (llama-server does).
	// Absent (false): it is never sent the field by the gateway (budget.go).
	ThinkingBudget bool `json:"thinking_budget,omitempty"`
	// CheckReplyModel says a reply must name Model as its model, else the attempt fails
	// (replymodel.go). Absent (false): the reply's model is replaced and never read. A local
	// openai deployment of a chat role only.
	CheckReplyModel bool `json:"check_reply_model,omitempty"`

	inflight  atomic.Int64 // requests being attempted on it now (least-in-flight balancing)
	restUntil atomic.Int64 // until when (unix ns) it rests for an empty stream (stream.go)
}

// RoleLimits is one budget for a whole role, across all its deployments.
type RoleLimits struct {
	WindowS     int      `json:"window_s"`
	MaxRequests *int     `json:"max_requests"`
	MaxTokens   *int     `json:"max_tokens"`
	MaxCost     *float64 `json:"max_cost"`
}

// KeyLimits is one budget for a key (no cost per key in v1).
type KeyLimits struct {
	WindowS     int  `json:"window_s"`
	MaxRequests *int `json:"max_requests"`
	MaxTokens   *int `json:"max_tokens"`
}

// Key is one caller key.
type Key struct {
	Alias      string     `json:"alias"`
	KeyEnv     string     `json:"key_env"`
	Owner      string     `json:"owner"`
	DataTier   string     `json:"data_tier"`
	TLPCeiling string     `json:"tlp_ceiling"`
	Roles      []string   `json:"roles"`
	Limits     *KeyLimits `json:"limits"`
	// ThinkingBudgetTokens is the most reasoning tokens one chat answer to this key may take on a
	// deployment with thinking_budget (budget.go). Absent (nil): the request is left as sent.
	ThinkingBudgetTokens *int `json:"thinking_budget_tokens,omitempty"`
	// RunBinding says whether the key's model calls carry a run token (runtoken.go): required,
	// optional or none. Absent is none.
	RunBinding *string `json:"run_binding,omitempty"`
	// Agent marks a key that carries agent traffic without a run token: the fleet stop counts it
	// as an agent's (fleet.go). Absent is false.
	Agent bool `json:"agent,omitempty"`

	ceiling Label
	roleSet map[string]bool
}

// TelemetryReader is the key that may read /v1/usage and nothing else.
type TelemetryReader struct {
	KeyEnv string `json:"key_env"`
}

// ConfigError lists every problem found; it never holds a secret value.
type ConfigError struct{ Problems []string }

func (e *ConfigError) Error() string {
	return "gateway config refused:\n  - " + strings.Join(e.Problems, "\n  - ")
}

// LoadConfig reads and validates the config file at path.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(data)
}

// ParseConfig decodes data strictly (unknown keys, missing keys, trailing data) and validates
// every rule of the contract.
func ParseConfig(data []byte) (*Config, error) {
	// encoding/json keeps the last of two equal keys and matches field names case-insensitively,
	// so a duplicate or a case variant would be read silently: refuse both before decoding.
	if err := uniqueKeys(data); err != nil {
		return nil, &ConfigError{[]string{"not a gateway config: " + err.Error()}}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, &ConfigError{[]string{"not a gateway config: " + err.Error()}}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, &ConfigError{[]string{"not a gateway config: data after the top-level object"}}
	}
	var probs []string
	if err := missingFields(data, reflect.TypeOf(c), "config", &probs); err != nil {
		return nil, &ConfigError{[]string{"not a gateway config: " + err.Error()}}
	}
	if len(probs) == 0 {
		probs = c.validate()
	}
	if len(probs) > 0 {
		return nil, &ConfigError{probs}
	}
	return &c, nil
}

// missingFields reports every struct field absent from the JSON (the contract spells out
// nulls, so an absent key is a renderer that does not match this reader).
func missingFields(data []byte, t reflect.Type, path string, probs *[]string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(data, &obj); err != nil {
			return err
		}
		tags := map[string]bool{}
		for i := 0; i < t.NumField(); i++ {
			if f := t.Field(i); f.IsExported() {
				name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				tags[name] = true
			}
		}
		for _, k := range sortedKeys(obj) {
			if !tags[k] {
				// DisallowUnknownFields lets a case variant through: keys must be the exact tag
				*probs = append(*probs, fmt.Sprintf("%s: unknown key %q (keys are matched exactly)", path, k))
			}
		}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
			if !f.IsExported() || name == "" {
				continue
			}
			// encoding/json reads a null into a non-pointer field as no change (false, "", a nil
			// slice), so a null where the contract has no null would pass as a zero value: only
			// a pointer field may be null
			if raw, ok := obj[name]; ok && (f.Type.Kind() != reflect.Pointer || opts == "omitempty") &&
				bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
				*probs = append(*probs, fmt.Sprintf("%s.%s: null is not allowed", path, name))
				continue
			}
			if opts == "omitempty" {
				// an optional plain number is 0 when it is absent, so a written 0 would be read as
				// left out, where the contract's minimum refuses it (a pointer field tells the two
				// apart, and an optional false means what an absent one does)
				if raw, ok := obj[name]; ok && isZeroNumber(f.Type.Kind(), raw) {
					*probs = append(*probs, fmt.Sprintf("%s.%s is 0: leave it out or give at least 1", path, name))
				}
				continue // omitempty marks the contract's optional keys
			}
			raw, ok := obj[name]
			if !ok {
				*probs = append(*probs, fmt.Sprintf("%s: missing %q", path, name))
				continue
			}
			if err := missingFields(raw, f.Type, path+"."+name, probs); err != nil {
				return err
			}
		}
	case reflect.Map:
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(data, &obj); err != nil {
			return err
		}
		for k, raw := range obj {
			if err := missingFields(raw, t.Elem(), path+"."+k, probs); err != nil {
				return err
			}
		}
	case reflect.Slice:
		var arr []json.RawMessage
		if err := json.Unmarshal(data, &arr); err != nil {
			return err
		}
		for i, raw := range arr {
			if err := missingFields(raw, t.Elem(), fmt.Sprintf("%s[%d]", path, i), probs); err != nil {
				return err
			}
		}
	}
	return nil
}

// isZeroNumber says whether raw is a zero written for a field of the plain numeric kind k.
func isZeroNumber(k reflect.Kind, raw json.RawMessage) bool {
	if k < reflect.Int || k > reflect.Float64 {
		return false
	}
	n, err := strconv.ParseFloat(string(bytes.TrimSpace(raw)), 64)
	return err == nil && n == 0
}

// Role returns the role with this alias, or nil.
func (c *Config) Role(alias string) *Role { return c.Roles[alias] }

// Alias is the role's alias.
func (r *Role) Alias() string { return r.alias }

// Ceiling is the role's TLP ceiling.
func (r *Role) Ceiling() Label { return r.ceiling }

// Ceiling is the key's sending TLP ceiling.
func (k *Key) Ceiling() Label { return k.ceiling }

// binding is the key's run_binding, none when it has none.
func (k *Key) binding() string {
	if k.RunBinding == nil {
		return bindingNone
	}
	return *k.RunBinding
}

// Allows says whether the key may call the role.
func (k *Key) Allows(role string) bool { return k.roleSet[role] }

// uniqueKeys walks every token of data and refuses an object that has the same key twice, at any
// level (the roles map included).
func uniqueKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return uniqueKeysValue(dec, "config")
}

func uniqueKeysValue(dec *json.Decoder, path string) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k, _ := kt.(string)
			if seen[k] {
				return fmt.Errorf("%s: key %q appears twice", path, k)
			}
			seen[k] = true
			if err := uniqueKeysValue(dec, path+"."+k); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	case json.Delim('['):
		for i := 0; dec.More(); i++ {
			if err := uniqueKeysValue(dec, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	}
	return nil
}
