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

// Keys sign run tokens, one set per verifier. It holds only the signing keys; it prints none.
type Keys struct {
	gateway, broker *signer
}

type signer struct {
	kid string
	key trace.Key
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
// start, as does a key both verifiers would hold, and keeps the signing ones. A nil t is nil
// Keys: no token is minted.
func Load(t *config.RunTokens, lookup func(string) (string, bool)) (*Keys, error) {
	if t == nil || (t.Gateway == nil && t.Broker == nil) {
		return nil, nil
	}
	seen := map[string]bool{} // the gateway's values: a verifier holding one could sign for it
	load := func(verifier string, keys *config.TokenKeys, shared bool) (*signer, error) {
		if keys == nil {
			return nil, nil
		}
		out := &signer{kid: keys.SigningKid}
		for kid, ref := range keys.Keys {
			at := "run_tokens." + verifier + ".keys." + kid
			v, err := Read(ref, lookup)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", at, err)
			}
			key, err := trace.NewKey(v)
			if err != nil {
				return nil, fmt.Errorf("%s: a key is at least %d bytes", at, trace.MinKeyBytes)
			}
			if !shared {
				seen[strings.TrimSpace(string(v))] = true // a file's value is trimmed, a variable's not
			} else if seen[strings.TrimSpace(string(v))] {
				return nil, fmt.Errorf("%s: the value of a gateway key; each verifier has its own", at)
			}
			if kid == out.kid {
				out.key = key
			}
		}
		return out, nil
	}
	gateway, err := load("gateway", t.Gateway, false)
	if err != nil {
		return nil, err
	}
	broker, err := load("broker", t.Broker, true)
	if err != nil {
		return nil, err
	}
	return &Keys{gateway: gateway, broker: broker}, nil
}

// Run is what a run's token says of it.
type Run struct {
	RunID, TraceID, AgentKey, KeyAlias string
	Budgets                            trace.Budgets
	// NoBroker: the run reaches no broker (a memory pass), so it gets no token for one.
	NoBroker bool
}

// Source holds the tokens of the runs being executed. It is the agent runner's TokenSource.
type Source struct {
	keys *Keys

	mu     sync.Mutex
	tokens map[string]*map[string]string // run id -> credential name -> token
}

// NewSource is a source with no keys yet: it mints nothing until SetKeys.
func NewSource() *Source { return &Source{tokens: map[string]*map[string]string{}} }

// SetKeys gives the source its signing keys, once, before any run is admitted.
func (s *Source) SetKeys(k *Keys) { s.keys = k }

// Issue mints r's tokens, which expire with deadline (plus the format's grace), and holds them
// until release is called: the gateway's for a run with a key alias, the broker's (which names
// none) for any run. names are the credential names the session may be given; none without keys.
func (s *Source) Issue(r Run, now, deadline time.Time) (names []string, release func(), err error) {
	release = func() {}
	if s == nil || s.keys == nil {
		return nil, release, nil
	}
	held := &map[string]string{}
	mint := func(name, audience, alias string, k *signer) error {
		token, err := trace.MintRunToken(k.key, trace.Claims{
			Audience: audience, Budgets: r.Budgets, KeyAlias: alias, KeyID: k.kid,
			Profile: "profile:" + r.AgentKey, RunID: r.RunID, TraceID: r.TraceID,
		}, now, deadline)
		if err == nil {
			(*held)[name] = token
			names = append(names, name)
		}
		return err
	}
	if s.keys.gateway != nil && r.KeyAlias != "" {
		if err := mint(runner.RunTokenGateway, trace.AudienceGateway, r.KeyAlias, s.keys.gateway); err != nil {
			return nil, release, err
		}
	}
	if s.keys.broker != nil && !r.NoBroker {
		if err := mint(runner.RunTokenBroker, trace.AudienceBroker, "", s.keys.broker); err != nil {
			return nil, release, err
		}
	}
	if len(names) == 0 {
		return nil, release, nil
	}
	s.mu.Lock()
	s.tokens[r.RunID] = held
	s.mu.Unlock()
	return names, func() {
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

// Gateway reports whether the gateway's token is minted, which needs a run's key alias.
func (s *Source) Gateway() bool { return s.Enabled() && s.keys.gateway != nil }

// RunToken implements the agent runner's TokenSource.
func (s *Source) RunToken(runID, name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := s.tokens[runID]; t != nil {
		if v, ok := (*t)[name]; ok {
			return []byte(v), nil
		}
	}
	return nil, errors.New("no token of that name is held for the run")
}

// Scrub replaces the run's tokens, if a session echoed one, in everything of res that may be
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
	// a held set is never written after it is published
	clean := func(v string) string {
		for _, token := range *t {
			v = strings.ReplaceAll(v, token, "[run-token]")
		}
		return v
	}
	for _, p := range []*string{&res.Response, &res.Stderr, &res.SessionID, &res.LocalFailedReason} {
		*p = clean(*p)
	}
	for k, v := range res.Usage {
		if str, ok := v.(string); ok {
			res.Usage[k] = clean(str)
		}
	}
}
