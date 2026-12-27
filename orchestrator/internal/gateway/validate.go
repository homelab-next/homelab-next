// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The patterns and lengths are those of schemas/platform/gateway_config.schema.json, which a test
// holds this reader to (conformance/fixtures/gateway_config_vectors.json): anything the schema
// refuses, this reader refuses. Go's $ matches only at the end of the text, as the schema's
// $(?!\n) does.
var (
	slugRE    = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)
	envRE     = regexp.MustCompile(`^HNX_SECRET_[A-Z0-9_]+$`)
	versionRE = regexp.MustCompile(`^([0-9]+)\.([0-9]+)$`)
	profileRE = regexp.MustCompile(`^profile:[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)
	modelRE   = regexp.MustCompile(`^[A-Za-z0-9._:/-]+$`)
	// a base URL's host is lower-case letters, digits, dots and hyphens, starting and ending
	// with a letter or digit, and its port at most five digits
	kidRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	baseURLRE = regexp.MustCompile(`^https?://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?$`)
)

// The schema's maxLength values (counted in characters, as JSON Schema counts them).
const (
	maxSlug    = 64  // name, role and key aliases, backend
	maxEnv     = 128 // every *_env
	maxModel   = 128 // model
	maxOwner   = 128 // owner
	maxBaseURL = 256 // base_url
	maxRunKeys = 2   // run_token_keys: two during a rotation

	maxWrapUpTurns         = 16
	maxWrapUpReserveTokens = 1 << 20
)

// matches reports whether s matches re and is at most max characters long.
func matches(re *regexp.Regexp, s string, max int) bool {
	return re.MatchString(s) && utf8.RuneCountInString(s) <= max
}

type problems []string

func (p *problems) add(format string, a ...any) { *p = append(*p, fmt.Sprintf(format, a...)) }

func (c *Config) validate() []string {
	var p problems
	if m := versionRE.FindStringSubmatch(c.Version); m == nil || m[1] != "1" {
		p.add("version %q: this gateway reads contract version 1.x", c.Version)
	}
	if c.Name != "" && !matches(slugRE, c.Name, maxSlug) {
		p.add("name %q is not a slug", c.Name)
	}
	checkEnv(&p, "admin_key_env", c.AdminKeyEnv)
	if c.TelemetryReader != nil {
		checkEnv(&p, "telemetry_reader.key_env", c.TelemetryReader.KeyEnv)
	}
	if len(c.Roles) == 0 {
		p.add("roles: at least one role is required")
	}
	for _, alias := range sortedKeys(c.Roles) {
		r := c.Roles[alias]
		if r == nil {
			p.add("role %s: null", alias)
			continue
		}
		r.alias = alias
		c.validateRole(&p, r)
	}
	for _, alias := range sortedKeys(c.Roles) {
		if r := c.Roles[alias]; r != nil {
			c.validateChain(&p, r)
		}
	}
	c.validateKeys(&p)
	c.validateRunTokens(&p)
	return p
}

func checkEnv(p *problems, where, name string) {
	if !matches(envRE, name, maxEnv) {
		p.add("%s %q is not an environment name HNX_SECRET_[A-Z0-9_]+ of at most %d characters", where, name, maxEnv)
	}
}

// checkCount: a count limit is null (no limit) or at least 1; a limit of 0 would refuse every
// call, which the contract spells as a role or key not listed.
func checkCount(p *problems, where string, v *int) {
	if v != nil && *v < 1 {
		p.add("%s: %d must be at least 1 or null", where, *v)
	}
}

func checkNumber(p *problems, where string, v *float64) {
	if v != nil && (math.IsNaN(*v) || math.IsInf(*v, 0) || *v < 0) {
		p.add("%s: must be a number >= 0", where)
	}
}

// checkPositive: a cost limit is null (no limit) or above 0.
func checkPositive(p *problems, where string, v *float64) {
	if v != nil && (math.IsNaN(*v) || math.IsInf(*v, 0) || *v <= 0) {
		p.add("%s: must be a number > 0 or null", where)
	}
}

func (c *Config) validateRole(p *problems, r *Role) {
	w := "role " + r.alias
	if !matches(slugRE, r.alias, maxSlug) {
		p.add("%s: the alias is not a slug of at most %d characters", w, maxSlug)
	}
	if r.Kind != "chat" && r.Kind != "embedding" && r.Kind != "decision" {
		p.add("%s: kind %q is not chat, embedding or decision", w, r.Kind)
	}
	if r.MaxContextTokens != nil && *r.MaxContextTokens <= 0 {
		p.add("%s: max_context_tokens must be positive or null", w)
	}
	var ok bool
	if r.ceiling, ok = ParseCanonical(r.TLPCeiling); !ok {
		p.add("%s: tlp_ceiling %q is not a canonical TLP label", w, r.TLPCeiling)
	} else if r.LeavesLab && !r.ceiling.AtOrBelow(Green) {
		// a role whose chain leaves the lab may carry at most green data out of it
		p.add("%s: the role leaves the lab, so its tlp_ceiling must be green or clear, not %s", w, r.TLPCeiling)
	}
	if len(r.Deployments) == 0 {
		p.add("%s: at least one deployment is required", w)
	}
	for i, d := range r.Deployments {
		if d == nil {
			p.add("%s: deployment %d is null", w, i+1)
			continue
		}
		validateDeployment(p, r, i, d)
	}
	set := 0
	for _, d := range r.Deployments {
		if d != nil && d.Priority != 0 {
			set++
		}
		if d != nil && d.Priority < 0 {
			p.add("%s: deployment %s: priority must be >= 1", w, d.ID)
		}
		if d != nil && d.MaxContextTokens < 0 {
			p.add("%s: deployment %s: max_context_tokens must be >= 1", w, d.ID)
		}
	}
	if set != 0 && set != len(nonNil(r)) {
		p.add("%s: some deployments have a priority and some do not; set it on all or on none", w)
	}
	if l := r.Limits; l != nil {
		if l.WindowS <= 0 {
			p.add("%s: limits.window_s must be > 0", w)
		}
		checkCount(p, w+": limits.max_requests", l.MaxRequests)
		checkCount(p, w+": limits.max_tokens", l.MaxTokens)
		checkPositive(p, w+": limits.max_cost", l.MaxCost)
		if l.MaxCost != nil && r.CostPer1KTokens == nil {
			p.add("%s: limits.max_cost needs cost_per_1k_tokens", w)
		}
	}
	checkNumber(p, w+": cost_per_1k_tokens", r.CostPer1KTokens)
}

func validateDeployment(p *problems, r *Role, i int, d *Deployment) {
	w := fmt.Sprintf("role %s deployment %d", r.alias, i+1)
	if want := r.alias + "-" + strconv.Itoa(i+1); d.ID != want {
		p.add("%s: id %q, expected %q", w, d.ID, want)
	}
	if !matches(slugRE, d.Backend, maxSlug) {
		p.add("%s: backend %q is not a slug of at most %d characters", w, d.Backend, maxSlug)
	}
	if d.Locality != "local" && d.Locality != "cloud" {
		p.add("%s: locality %q is not local or cloud", w, d.Locality)
	}
	if d.Protocol != "openai" && d.Protocol != "anthropic" {
		p.add("%s: protocol %q is not openai or anthropic", w, d.Protocol)
	}
	if !matches(modelRE, d.Model, maxModel) {
		p.add("%s: model %q is not 1 to %d of A-Z a-z 0-9 . _ : / -", w, d.Model, maxModel)
	}
	if d.APIKeyEnv != nil {
		checkEnv(p, w+": api_key_env", *d.APIKeyEnv)
	}
	if err := checkBaseURL(d.BaseURL); err != "" {
		p.add("%s: base_url %q %s", w, d.BaseURL, err)
	} else if !matches(baseURLRE, d.BaseURL, maxBaseURL) {
		p.add("%s: base_url %q: the host must be lower-case letters, digits, dots and hyphens "+
			"(no IPv6 literal, no trailing dot), the port 1 to 5 digits, at most %d characters", w, d.BaseURL, maxBaseURL)
	}
	if d.Protocol == "anthropic" && r.Kind == "embedding" {
		p.add("%s: an embedding role cannot be served by an anthropic deployment", w)
	}
	if d.Protocol == "anthropic" && r.Kind == "decision" {
		p.add("%s: a decision role cannot be served by an anthropic deployment", w)
	}
	// a provider may answer 400 to a field it does not know
	if d.ThinkingBudget && (d.Locality != "local" || d.Protocol != "openai") {
		p.add("%s: thinking_budget is for a local openai deployment only", w)
	}
	// a decision reply names no model and an embedding reply repeats the request's
	if d.CheckReplyModel && (d.Locality != "local" || d.Protocol != "openai" || r.Kind != "chat") {
		p.add("%s: check_reply_model is for a local openai deployment of a chat role only", w)
	}
	if d.Locality == "cloud" && !r.LeavesLab {
		p.add("%s: a cloud deployment on a role with leaves_lab false", w)
	}
}

func checkBaseURL(s string) string {
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return "is not a URL"
	case u.Scheme != "http" && u.Scheme != "https":
		return "must be http or https"
	case u.Host == "" || u.Hostname() == "":
		return "has no host"
	case u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.ContainsAny(s, "?#"):
		return "must be scheme://host[:port] only"
	case u.Path != "":
		return "must have no path and no trailing slash"
	}
	return ""
}

func (c *Config) validateChain(p *problems, r *Role) {
	w := "role " + r.alias
	seen := map[string]bool{}
	for _, f := range r.Fallbacks {
		fr := c.Roles[f]
		switch {
		case f == r.alias:
			p.add("%s: fallbacks name the role itself", w)
		case seen[f]:
			p.add("%s: fallback %s is listed twice", w, f)
		case fr == nil:
			p.add("%s: fallback %s is not a role", w, f)
		case fr.Kind != r.Kind:
			p.add("%s: fallback %s is a %s role but role %s is a %s role: a fallback must be the same kind",
				w, f, fr.Kind, r.alias, r.Kind)
		case fr.LeavesLab && !r.LeavesLab:
			p.add("%s: fallback %s leaves the lab, so the role must have leaves_lab true", w, f)
		}
		seen[f] = true
	}
}

func (c *Config) validateKeys(p *problems) {
	aliases := map[string]bool{}
	envs := map[string]string{c.AdminKeyEnv: "admin_key_env"}
	if c.TelemetryReader != nil {
		claimEnv(p, envs, c.TelemetryReader.KeyEnv, "telemetry_reader")
	}
	for _, r := range c.Roles {
		for _, d := range nonNil(r) {
			if d.APIKeyEnv != nil {
				if who, ok := envs[*d.APIKeyEnv]; ok {
					p.add("deployment %s: api_key_env %s is also the env of %s", d.ID, *d.APIKeyEnv, who)
				}
			}
		}
	}
	prev := ""
	for i, k := range c.Keys {
		if k == nil {
			p.add("key %d is null", i+1)
			continue
		}
		w := "key " + k.Alias
		if !matches(slugRE, k.Alias, maxSlug) {
			p.add("%s: the alias is not a slug of at most %d characters", w, maxSlug)
		}
		if aliases[k.Alias] {
			p.add("%s: the alias is declared twice", w)
		}
		if k.Alias < prev {
			p.add("%s: keys must be sorted by alias", w)
		}
		prev, aliases[k.Alias] = k.Alias, true
		checkEnv(p, w+": key_env", k.KeyEnv)
		claimEnv(p, envs, k.KeyEnv, w)
		for _, r := range c.Roles {
			for _, d := range nonNil(r) {
				if d.APIKeyEnv != nil && *d.APIKeyEnv == k.KeyEnv {
					p.add("%s: key_env %s is also deployment %s's api_key_env", w, k.KeyEnv, d.ID)
				}
			}
		}
		c.validateKey(p, w, k)
	}
}

// minRequiredFrom is the earliest run_binding_required_from taken.
var minRequiredFrom = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// validateRunTokens is the run token part of the contract (ADR-0047 decision 5), and the fleet
// stop key's (decision 11), which is judged the same way.
func (c *Config) validateRunTokens(p *problems) {
	envs := map[string]string{c.AdminKeyEnv: "admin_key_env"}
	if c.TelemetryReader != nil {
		envs[c.TelemetryReader.KeyEnv] = "telemetry_reader"
	}
	for _, k := range c.Keys {
		if k != nil {
			envs[k.KeyEnv] = "key " + k.Alias
		}
	}
	for alias, r := range c.Roles {
		for _, d := range nonNil(r) {
			if d.APIKeyEnv != nil {
				envs[*d.APIKeyEnv] = "role " + alias
			}
		}
	}
	if h := c.Honeytokens; h != nil {
		for _, what := range h.validate() {
			p.add("%s", what)
		}
		if h.DigestKeyEnv != "" {
			checkEnv(p, "honeytokens.digest_key_env", h.DigestKeyEnv)
			claimEnv(p, envs, h.DigestKeyEnv, "honeytokens.digest_key_env")
		}
	}
	if env := c.FleetStopKeyEnv; env != nil {
		checkEnv(p, "fleet_stop_key_env", *env)
		claimEnv(p, envs, *env, "fleet_stop_key_env")
	}
	if c.RunTokenKeys != nil && (len(c.RunTokenKeys) == 0 || len(c.RunTokenKeys) > maxRunKeys) {
		p.add("run_token_keys: one key, or two during a rotation")
	}
	for _, kid := range sortedKeys(c.RunTokenKeys) {
		w := "run_token_keys." + kid
		if !matches(kidRE, kid, maxSlug) {
			p.add("run_token_keys: %q is not a kid", kid)
		}
		checkEnv(p, w, c.RunTokenKeys[kid])
		claimEnv(p, envs, c.RunTokenKeys[kid], w)
	}
	for _, f := range []struct {
		name string
		v    *int
		max  int
	}{{"run_wrap_up_turns", c.RunWrapUpTurns, maxWrapUpTurns},
		{"run_wrap_up_reserve_tokens", c.RunWrapUpReserveTokens, maxWrapUpReserveTokens}} {
		if f.v != nil && (*f.v < 0 || *f.v > f.max) {
			p.add("%s: from 0 to %d", f.name, f.max)
		}
	}
	if c.RunBindingRequiredFrom != nil {
		day, err := time.Parse("2006-01-02", *c.RunBindingRequiredFrom)
		if err != nil {
			p.add("run_binding_required_from %q is not a date (YYYY-MM-DD)", *c.RunBindingRequiredFrom)
		} else if day.Before(minRequiredFrom) {
			// Go's zero time means "no date": nothing near it is taken for one
			p.add("run_binding_required_from %q is before %s", *c.RunBindingRequiredFrom,
				minRequiredFrom.Format("2006-01-02"))
		}
		c.requiredFrom = day
	}
	for _, k := range c.Keys {
		if k == nil || k.RunBinding == nil {
			continue
		}
		switch *k.RunBinding {
		case bindingNone:
		case bindingRequired, bindingOptional:
			if len(c.RunTokenKeys) == 0 {
				p.add("key %s: run_binding %s needs run_token_keys", k.Alias, *k.RunBinding)
			}
		default:
			p.add("key %s: run_binding %q is not required, optional or none", k.Alias, *k.RunBinding)
		}
	}
}

func claimEnv(p *problems, envs map[string]string, env, who string) {
	if other, ok := envs[env]; ok {
		p.add("%s: env %s is already used by %s", who, env, other)
		return
	}
	envs[env] = who
}

func nonNil(r *Role) []*Deployment {
	if r == nil {
		return nil
	}
	out := make([]*Deployment, 0, len(r.Deployments))
	for _, d := range r.Deployments {
		if d != nil {
			out = append(out, d)
		}
	}
	return out
}

func (c *Config) validateKey(p *problems, w string, k *Key) {
	if k.Owner != k.Alias && !matches(profileRE, k.Owner, maxOwner) {
		p.add("%s: owner %q is neither profile:<id> nor the alias", w, k.Owner)
	}
	if k.DataTier != "local-only" && k.DataTier != "cloud-allowed" {
		p.add("%s: data_tier %q is not local-only or cloud-allowed", w, k.DataTier)
	}
	var ok bool
	if k.ceiling, ok = ParseCanonical(k.TLPCeiling); !ok {
		p.add("%s: tlp_ceiling %q is not a canonical TLP label", w, k.TLPCeiling)
	}
	if !sort.StringsAreSorted(k.Roles) {
		p.add("%s: roles must be sorted", w)
	}
	k.roleSet = map[string]bool{}
	for _, name := range k.Roles {
		r := c.Roles[name]
		switch {
		case k.roleSet[name]:
			p.add("%s: role %s is listed twice", w, name)
		case r == nil:
			p.add("%s: role %s is not in roles", w, name)
		case k.DataTier == "local-only" && (r.LeavesLab || hasCloud(r)):
			p.add("%s: a local-only key lists role %s, which leaves the lab", w, name)
		}
		k.roleSet[name] = true
	}
	for _, name := range k.Roles {
		if r := c.Roles[name]; r != nil {
			for _, f := range r.Fallbacks {
				if !k.roleSet[f] {
					p.add("%s: role %s falls back to %s, which the key does not list", w, name, f)
				}
			}
		}
	}
	if b := k.ThinkingBudgetTokens; b != nil {
		c.validateThinkingBudget(p, w, k, *b)
	}
	if l := k.Limits; l != nil {
		if l.WindowS <= 0 {
			p.add("%s: limits.window_s must be > 0", w)
		}
		checkCount(p, w+": limits.max_requests", l.MaxRequests)
		checkCount(p, w+": limits.max_tokens", l.MaxTokens)
	}
}

// validateThinkingBudget: a budget is at least 1 and, on every role where it would be sent,
// below the role's max_context_tokens when that is declared (the config states no output limit).
func (c *Config) validateThinkingBudget(p *problems, w string, k *Key, budget int) {
	if budget < 1 {
		p.add("%s: thinking_budget_tokens: %d must be a positive integer", w, budget)
		return
	}
	for _, name := range k.Roles {
		r := c.Roles[name]
		if r == nil || r.Kind != "chat" || !hasThinkingBudget(r) || r.MaxContextTokens == nil {
			continue
		}
		if budget >= *r.MaxContextTokens {
			p.add("%s: thinking_budget_tokens: %d must be below role %s's max_context_tokens %d",
				w, budget, name, *r.MaxContextTokens)
		}
	}
}

func hasThinkingBudget(r *Role) bool {
	for _, d := range nonNil(r) {
		if d.ThinkingBudget {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func hasCloud(r *Role) bool {
	for _, d := range nonNil(r) {
		if d.Locality == "cloud" {
			return true
		}
	}
	return false
}
