// SPDX-License-Identifier: Apache-2.0

// Package accept is the controller's acceptance verifier: the per-profile contract a run's output
// must meet before the controller calls the run accepted, and the deterministic code that measures
// it. A contract is a closed YAML file (<agent_key>.yml in the config's acceptance_dir); a check
// is code over the run's own output (its findings directory and the last line of its answer), never
// a model's opinion. A check that cannot be measured because of a fault of the environment is
// unchecked, never a reject.
package accept

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Modes of a contract.
const (
	// ModeShadow records and publishes the verdict and changes nothing about the job.
	ModeShadow = "shadow"
	// ModeEnforce fails the job (failure class rejected) on a reject.
	ModeEnforce = "enforce"
)

// Check kinds.
const (
	KindFinding        = "finding"
	KindAnswerLastLine = "answer_last_line"
	KindFrontMatter    = "front_matter"
	KindConsistency    = "consistency"
)

// Limits that keep a contract file small and its meaning plain.
const (
	maxContractBytes = 64 << 10
	maxChecks        = 32
	maxListItems     = 64
	maxItemBytes     = 256
)

var (
	idPattern   = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	keyPattern  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	pathPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*/$`)
)

// Contract is one profile's acceptance contract.
type Contract struct {
	SchemaVersion int      `yaml:"schema_version"`
	AgentKey      string   `yaml:"agent_key"`
	System        string   `yaml:"system"`
	Mode          string   `yaml:"mode"`
	ShadowFrom    string   `yaml:"shadow_from"`
	Checks        []*Check `yaml:"checks"`
}

// Check is one check. Which fields may be set depends on Kind (validate refuses the rest). Message
// (or its alias What) is the fixed, authored text the job's failure reason carries when the check
// fails; it never comes from the run.
type Check struct {
	ID      string `yaml:"id"`
	Kind    string `yaml:"kind"`
	Message string `yaml:"message"`
	What    string `yaml:"what"`

	// finding
	Min                 *int             `yaml:"min"`
	Max                 *int             `yaml:"max"`
	Count               *int             `yaml:"count"`
	PathPrefix          string           `yaml:"path_prefix"`
	RequiredFrontMatter []string         `yaml:"required_front_matter"`
	Values              map[string][]any `yaml:"values"`

	// answer_last_line
	In    []string `yaml:"in"`
	OneOf []string `yaml:"one_of"`

	// front_matter: either Of + Required (the finding's own fields) or List + ItemFields (a list
	// of rows each carrying fields)
	Of           string            `yaml:"of"`
	Required     []string          `yaml:"required"`
	List         string            `yaml:"list"`
	MinItems     *int              `yaml:"min_items"`
	ItemFields   []string          `yaml:"item_fields"`
	ItemTypes    map[string]string `yaml:"item_types"`
	VerdictOneOf []string          `yaml:"verdict_one_of"`
	Consistency  []string          `yaml:"consistency"`

	// consistency
	Rules []*Rule `yaml:"rules"`
}

// Rule is one consistency rule: when the answer's last line is exactly When.AnswerLastLine, every
// finding's front matter must hold each Require key equal to its value.
type Rule struct {
	When    RuleWhen       `yaml:"when"`
	Require map[string]any `yaml:"require"`
}

// RuleWhen is a rule's condition.
type RuleWhen struct {
	AnswerLastLine string `yaml:"answer_last_line"`
}

// DefaultMessage is the message of a check that authors none, by kind.
func DefaultMessage(kind string) string {
	switch kind {
	case KindFinding:
		return "the run did not leave the finding its contract asks for"
	case KindAnswerLastLine:
		return "the last line of the answer is not one of the contract's lines"
	case KindFrontMatter:
		return "the finding's front matter does not carry what the contract requires"
	case KindConsistency:
		return "the answer and the finding disagree"
	}
	return "the check failed"
}

// Text is the fixed message of the check: authored, else the default of its kind.
func (c *Check) Text() string {
	if c.Message != "" {
		return c.Message
	}
	if c.What != "" {
		return c.What
	}
	return DefaultMessage(c.Kind)
}

// Parse reads and validates one contract. The schema is closed: an unknown key, a key that does not
// belong to the check's kind, a duplicate id or a value out of range is an error naming it.
func Parse(data []byte) (*Contract, error) {
	if len(data) > maxContractBytes {
		return nil, fmt.Errorf("the contract is larger than %d bytes", maxContractBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Contract
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("the contract does not parse: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("the contract holds more than one YAML document")
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Contract) validate() error {
	switch c.SchemaVersion {
	case 0:
		c.SchemaVersion = 1
	case 1:
	default:
		return fmt.Errorf("schema_version %d is not supported (1)", c.SchemaVersion)
	}
	if !idPattern.MatchString(c.AgentKey) {
		return fmt.Errorf("agent_key %q is not a slug", c.AgentKey)
	}
	if c.System != "" && !idPattern.MatchString(c.System) {
		return fmt.Errorf("system %q is not a slug", c.System)
	}
	if c.ShadowFrom != "" && !regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`).MatchString(c.ShadowFrom) {
		return fmt.Errorf("shadow_from %q is not a date (YYYY-MM-DD)", c.ShadowFrom)
	}
	if c.Mode != ModeShadow && c.Mode != ModeEnforce {
		return fmt.Errorf("mode %q: want %s or %s", c.Mode, ModeShadow, ModeEnforce)
	}
	if len(c.Checks) == 0 || len(c.Checks) > maxChecks {
		return fmt.Errorf("checks: want 1 to %d, got %d", maxChecks, len(c.Checks))
	}
	seen := map[string]bool{}
	for i, ck := range c.Checks {
		if ck == nil {
			return fmt.Errorf("checks[%d] is empty", i)
		}
		if !idPattern.MatchString(ck.ID) {
			return fmt.Errorf("checks[%d]: id %q is not a slug", i, ck.ID)
		}
		if seen[ck.ID] {
			return fmt.Errorf("check %s: the id is used twice", ck.ID)
		}
		seen[ck.ID] = true
		if err := ck.validate(); err != nil {
			return fmt.Errorf("check %s: %w", ck.ID, err)
		}
	}
	return nil
}

// set names the fields of a check that are set, for the per-kind refusal of the rest.
func (ck *Check) set() map[string]bool {
	return map[string]bool{
		"min": ck.Min != nil, "max": ck.Max != nil, "count": ck.Count != nil,
		"path_prefix": ck.PathPrefix != "", "required_front_matter": ck.RequiredFrontMatter != nil,
		"values": ck.Values != nil, "in": ck.In != nil, "one_of": ck.OneOf != nil,
		"of": ck.Of != "", "required": ck.Required != nil, "list": ck.List != "",
		"min_items": ck.MinItems != nil, "item_fields": ck.ItemFields != nil,
		"item_types": ck.ItemTypes != nil, "verdict_one_of": ck.VerdictOneOf != nil,
		"consistency": ck.Consistency != nil, "rules": ck.Rules != nil,
	}
}

var kindFields = map[string][]string{
	KindFinding:        {"min", "max", "count", "path_prefix", "required_front_matter", "values"},
	KindAnswerLastLine: {"in", "one_of"},
	KindFrontMatter:    {"of", "required", "list", "min_items", "item_fields", "item_types", "verdict_one_of", "consistency"},
	KindConsistency:    {"rules"},
}

func (ck *Check) validate() error {
	allowed, ok := kindFields[ck.Kind]
	if !ok {
		return fmt.Errorf("kind %q: want finding, answer_last_line, front_matter or consistency", ck.Kind)
	}
	ok2 := map[string]bool{}
	for _, f := range allowed {
		ok2[f] = true
	}
	for f, isSet := range ck.set() {
		if isSet && !ok2[f] {
			return fmt.Errorf("%s does not belong to a %s check", f, ck.Kind)
		}
	}
	if ck.Message != "" && ck.What != "" {
		return errors.New("message and what are the same field: set one")
	}
	if len(ck.Text()) > 240 || strings.ContainsAny(ck.Text(), "\r\n") {
		return errors.New("the message is one line of at most 240 bytes")
	}
	switch ck.Kind {
	case KindFinding:
		return ck.validateFinding()
	case KindAnswerLastLine:
		if (ck.In == nil) == (ck.OneOf == nil) {
			return errors.New("set exactly one of in and one_of")
		}
		return checkLines(ck.lines())
	case KindFrontMatter:
		return ck.validateFrontMatter()
	default:
		return ck.validateConsistency()
	}
}

func (ck *Check) lines() []string {
	if ck.In != nil {
		return ck.In
	}
	return ck.OneOf
}

func checkLines(lines []string) error {
	if len(lines) == 0 || len(lines) > maxListItems {
		return fmt.Errorf("want 1 to %d lines", maxListItems)
	}
	for _, l := range lines {
		if l == "" || len(l) > maxItemBytes || strings.TrimSpace(l) != l || strings.ContainsAny(l, "\r\n") {
			return fmt.Errorf("line %q is empty, long, padded or has a line break", l)
		}
	}
	return nil
}

func (ck *Check) validateFinding() error {
	if ck.Count != nil && (ck.Min != nil || ck.Max != nil) {
		return errors.New("count and min/max are two ways to say the same: set one")
	}
	for _, n := range []*int{ck.Min, ck.Max, ck.Count} {
		if n != nil && (*n < 0 || *n > 1000) {
			return errors.New("min, max and count are 0 to 1000")
		}
	}
	if ck.Min != nil && ck.Max != nil && *ck.Min > *ck.Max {
		return errors.New("min is above max")
	}
	if ck.PathPrefix != "" && (!pathPattern.MatchString(ck.PathPrefix) || strings.Contains("/"+ck.PathPrefix, "/../") || strings.Contains("/"+ck.PathPrefix, "/./")) {
		return fmt.Errorf("path_prefix %q is not a relative directory prefix ending in /", ck.PathPrefix)
	}
	if err := checkKeys(ck.RequiredFrontMatter); err != nil {
		return fmt.Errorf("required_front_matter: %w", err)
	}
	for k, vs := range ck.Values {
		if !keyPattern.MatchString(k) {
			return fmt.Errorf("values: %q is not a field name", k)
		}
		if len(vs) == 0 || len(vs) > maxListItems {
			return fmt.Errorf("values.%s: want 1 to %d values", k, maxListItems)
		}
		for _, v := range vs {
			if !scalar(v) {
				return fmt.Errorf("values.%s: every value is a string, number or boolean", k)
			}
		}
	}
	return nil
}

func checkKeys(keys []string) error {
	if len(keys) > maxListItems {
		return fmt.Errorf("at most %d names", maxListItems)
	}
	for _, k := range keys {
		if !keyPattern.MatchString(k) {
			return fmt.Errorf("%q is not a field name", k)
		}
	}
	return nil
}

func scalar(v any) bool {
	switch v.(type) {
	case string, bool, int, int64, uint64, float64:
		return true
	}
	return false
}

func (ck *Check) validateFrontMatter() error {
	hasOf := ck.Of != "" || ck.Required != nil
	hasList := ck.List != "" || ck.ItemFields != nil
	if hasOf == hasList {
		return errors.New("set either of + required, or list + item_fields")
	}
	if hasOf {
		if ck.Of != "finding" || len(ck.Required) == 0 {
			return errors.New("of is finding, and required lists the fields")
		}
		for _, f := range []bool{ck.MinItems != nil, ck.ItemTypes != nil, ck.VerdictOneOf != nil, ck.Consistency != nil} {
			if f {
				return errors.New("min_items, item_types, verdict_one_of and consistency belong to the list form")
			}
		}
		return checkKeys(ck.Required)
	}
	if !keyPattern.MatchString(ck.List) || len(ck.ItemFields) == 0 {
		return errors.New("list names the field and item_fields the row's fields")
	}
	if ck.MinItems != nil && (*ck.MinItems < 0 || *ck.MinItems > 1000) {
		return errors.New("min_items is 0 to 1000")
	}
	if err := checkKeys(ck.ItemFields); err != nil {
		return fmt.Errorf("item_fields: %w", err)
	}
	for k, t := range ck.ItemTypes {
		if !keyPattern.MatchString(k) || len(t) > 240 {
			return fmt.Errorf("item_types: %q is not a field name or its text is long", k)
		}
	}
	if ck.VerdictOneOf != nil {
		if len(ck.VerdictOneOf) == 0 || len(ck.VerdictOneOf) > maxListItems {
			return errors.New("verdict_one_of: want a short list")
		}
		has := false
		for _, f := range ck.ItemFields {
			has = has || f == "verdict"
		}
		if !has {
			return errors.New("verdict_one_of needs item_fields to name verdict")
		}
	}
	if len(ck.Consistency) > maxListItems {
		return errors.New("consistency: too many lines")
	}
	return nil
}

func (ck *Check) validateConsistency() error {
	if len(ck.Rules) == 0 || len(ck.Rules) > maxListItems {
		return fmt.Errorf("rules: want 1 to %d", maxListItems)
	}
	for i, r := range ck.Rules {
		if r == nil || r.When.AnswerLastLine == "" || len(r.Require) == 0 {
			return fmt.Errorf("rules[%d]: needs when.answer_last_line and require", i)
		}
		if err := checkLines([]string{r.When.AnswerLastLine}); err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
		for k, v := range r.Require {
			if !keyPattern.MatchString(k) || !scalar(v) {
				return fmt.Errorf("rules[%d]: require.%s is not a field name with a scalar value", i, k)
			}
		}
	}
	return nil
}

// Load reads every <agent_key>.yml in dir (a missing dir is an error: the site named it). A file
// whose agent_key differs from its name is an error. The result is keyed by agent key. Problems
// are all reported, sorted.
func Load(dir string) (map[string]*Contract, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("acceptance_dir: %w", err)
	}
	out := map[string]*Contract{}
	var problems []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, ".") || filepath.Ext(name) != ".yml" {
			continue
		}
		if !e.Type().IsRegular() {
			problems = append(problems, name+": not a regular file")
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			problems = append(problems, name+": "+err.Error())
			continue
		}
		c, err := Parse(data)
		if err != nil {
			problems = append(problems, name+": "+err.Error())
			continue
		}
		if want := strings.TrimSuffix(name, ".yml"); c.AgentKey != want {
			problems = append(problems, fmt.Sprintf("%s: agent_key %q does not match the file name", name, c.AgentKey))
			continue
		}
		out[c.AgentKey] = c
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, fmt.Errorf("acceptance_dir: %s", strings.Join(problems, "; "))
	}
	return out, nil
}
