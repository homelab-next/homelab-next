// SPDX-License-Identifier: Apache-2.0

// Package runauth mints a run's tokens (ADR-0047 decision 5) and holds them for the runner that
// delivers them. A token is in memory only, from the run's dispatch to its executor's return: it
// is never stored, logged or served, and a restart mints new ones.
package runauth

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/backends"
	"github.com/homelab-next/homelab-next/orchestrator/internal/config"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/trace"
)

// Keys sign run tokens. It holds only the signing keys; it prints none.
type Keys struct {
	gatewayKid string
	gateway    trace.Key
}

// maxKeyFile bounds a key file.
const maxKeyFile = 4096

// Read reads one secret: the variable's value, or the file's with the space around it trimmed.
// The error names the variable or the file, never the content.
func Read(ref config.SecretRef, lookup func(string) (string, bool)) ([]byte, error) {
	if ref.Env != "" {
		v, ok := lookup(ref.Env)
		if !ok || v == "" {
			return nil, fmt.Errorf("environment variable %s is missing or empty", ref.Env)
		}
		return []byte(v), nil
	}
	f, err := os.Open(ref.File)
	if err != nil {
		return nil, fmt.Errorf("key file %s: cannot be opened", ref.File)
	}
	defer f.Close()
	buf := make([]byte, maxKeyFile+1)
	n, _ := f.Read(buf)
	v := strings.TrimSpace(string(buf[:n]))
	if n > maxKeyFile || v == "" {
		return nil, fmt.Errorf("key file %s: empty or over %d bytes", ref.File, maxKeyFile)
	}
	return []byte(v), nil
}

// Load reads every key of t, so a missing or short one (the next rotation's included) fails the
// start, and keeps the signing ones. A nil t is nil Keys: no token is minted.
func Load(t *config.RunTokens, lookup func(string) (string, bool)) (*Keys, error) {
	if t == nil || t.Gateway == nil {
		return nil, nil
	}
	k := &Keys{gatewayKid: t.Gateway.SigningKid}
	for kid, ref := range t.Gateway.Keys {
		v, err := Read(ref, lookup)
		if err != nil {
			return nil, fmt.Errorf("run_tokens.gateway.keys.%s: %w", kid, err)
		}
		key, err := trace.NewKey(v)
		if err != nil {
			return nil, fmt.Errorf("run_tokens.gateway.keys.%s: a key is at least %d bytes", kid, trace.MinKeyBytes)
		}
		if kid == k.gatewayKid {
			k.gateway = key
		}
	}
	return k, nil
}

// Run is what a run's token says of it.
type Run struct {
	RunID, TraceID, AgentKey, KeyAlias string
	Budgets                            trace.Budgets
}

// Source holds the tokens of the runs being executed. It is the agent runner's TokenSource.
type Source struct {
	keys *Keys

	mu     sync.Mutex
	tokens map[string]*string // run id -> its gateway token
}

// NewSource is a source with no keys yet: it mints nothing until SetKeys.
func NewSource() *Source { return &Source{tokens: map[string]*string{}} }

// SetKeys gives the source its signing keys, once, before any run is admitted.
func (s *Source) SetKeys(k *Keys) { s.keys = k }

// Issue mints r's tokens, which expire with deadline (plus the format's grace), and holds them
// until release is called. names are the credential names the session may be given; none
// without keys.
func (s *Source) Issue(r Run, now, deadline time.Time) (names []string, release func(), err error) {
	release = func() {}
	if s == nil || s.keys == nil {
		return nil, release, nil
	}
	token, err := trace.MintRunToken(s.keys.gateway, trace.Claims{
		Audience: trace.AudienceGateway, Budgets: r.Budgets, KeyAlias: r.KeyAlias, KeyID: s.keys.gatewayKid,
		Profile: "profile:" + r.AgentKey, RunID: r.RunID, TraceID: r.TraceID,
	}, now, deadline)
	if err != nil {
		return nil, release, err
	}
	held := &token
	s.mu.Lock()
	s.tokens[r.RunID] = held
	s.mu.Unlock()
	return []string{runner.RunTokenGateway}, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		// only its own: the run may have been admitted again already
		if s.tokens[r.RunID] == held {
			delete(s.tokens, r.RunID)
		}
	}, nil
}

// Enabled reports whether tokens are minted.
func (s *Source) Enabled() bool { return s != nil && s.keys != nil }

// RunToken implements the agent runner's TokenSource.
func (s *Source) RunToken(runID, name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tokens[runID]
	if t == nil || name != runner.RunTokenGateway {
		return nil, errors.New("no token of that name is held for the run")
	}
	return []byte(*t), nil
}

// Scrub replaces the run's token, if a session echoed it, in everything of res that may be
// stored or logged.
func (s *Source) Scrub(runID string, res *backends.Result) {
	if s == nil {
		return
	}
	s.mu.Lock()
	t := s.tokens[runID]
	s.mu.Unlock()
	if t == nil {
		return
	}
	clean := func(v string) string { return strings.ReplaceAll(v, *t, "[run-token]") }
	for _, p := range []*string{&res.Response, &res.Stderr, &res.SessionID, &res.LocalFailedReason} {
		*p = clean(*p)
	}
	for k, v := range res.Usage {
		if str, ok := v.(string); ok {
			res.Usage[k] = clean(str)
		}
	}
}
