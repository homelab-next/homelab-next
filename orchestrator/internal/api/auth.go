// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// Authentication. Each caller has its own bearer token; the controller holds only each token's
// SHA-256, so the tokens file is no credential store. Tokens are high-entropy random strings
// (openssl rand -hex 32), which is why an unsalted digest suffices, unlike for a password.
//
// Scopes:
//   - jobs: POST /jobs, GET /jobs, GET /jobs/{id}, POST /jobs/{id}/cancel, limited to the
//     caller's own jobs (store.Job.SubmittedBy): GET /jobs lists only them, and another caller's
//     run id is a 404.
//   - read: a read-only view of the fleet for dashboards: GET /jobs over every caller's jobs
//     (summaries only) and GET /admin/queue-summary.
//   - status: GET /admin/queue-summary only: the counts and the oldest queued job's age, no
//     job's summary. The summary names that job's run id only to a request GET /jobs would list
//     it to (mayListJob).
//   - metrics: GET /metrics.
//   - stop: POST /admin/fleet/stop and GET /admin/fleet, never POST /admin/fleet/start: it can
//     be given to automation that must not restart the fleet (ADR-0047 decision 11).
//   - admin: everything above for every caller's jobs, plus /admin/* and /debug/pprof/* (when
//     served at all).
//   - consolidate: the memory passes' timer (ADR-0050): POST /jobs for a pass and nothing else,
//     GET /jobs listing passes only, and GET /jobs/{id} with its tool calls for a pass; any other
//     run id is a 404. No cancel, no resubmit. A token holds it alone.
//
// Actors (ADR-0045 decision 9): a token with names_actors, the broker's, says in the
// On-Behalf-Of header which actor a request is for. The job it submits is recorded for that
// actor, and a read or cancel that names one reaches only that actor's jobs, whatever else the
// token may do. Without the header a jobs token reaches only its own jobs submitted for no
// actor. A token without names_actors that sends the header is refused.
//
// Open, no token: GET /healthz, GET /health (whether the fleet is stopped, and by which switch) and GET /admin/backend-health (whose error text only an admin
// token sees), so a liveness probe and a status page need no credential.

// Scope names a class of routes a token may call.
type Scope string

const (
	ScopeJobs    Scope = "jobs"
	ScopeMetrics Scope = "metrics"
	ScopeAdmin   Scope = "admin"
	ScopeRead    Scope = "read"
	ScopeStatus  Scope = "status"
	ScopeStop    Scope = "stop"
	// ScopeConsolidate stands alone in a token: beside another scope it could only widen it.
	ScopeConsolidate Scope = "consolidate"
)

// scopeOpen marks a route that needs no token.
const scopeOpen Scope = ""

// MaxTokensFileBytes bounds the tokens file.
const MaxTokensFileBytes = 1 << 20

// TokenEntry is one caller in the tokens file.
type TokenEntry struct {
	Caller string   `yaml:"caller"`
	SHA256 string   `yaml:"sha256"`
	Scopes []string `yaml:"scopes"`
	// NamesActors lets this caller name the actor a request is for (ActorHeader).
	NamesActors bool `yaml:"names_actors,omitempty"`
	// ResubmitActors are the actors that, named by this caller, may resubmit any run the
	// caller submitted, whoever it was for (the retry of failed jobs). It gives no read and
	// no cancel. Only with names_actors.
	ResubmitActors []string `yaml:"resubmit_actors,omitempty"`
}

// OptionalTokenKeys are the keys of a TokenEntry a controller of an earlier release refuses.
func OptionalTokenKeys() []string { return []string{"names_actors", "resubmit_actors"} }

type tokensFile struct {
	Tokens []TokenEntry `yaml:"tokens"`
}

type credential struct {
	caller string
	digest [sha256.Size]byte
	scopes map[Scope]bool
	// namesActors: the caller may send ActorHeader.
	namesActors    bool
	resubmitActors []string
}

// Authenticator checks bearer tokens against a set of digests. Reload swaps the set atomically,
// so a rotation needs no restart (which would end every running job).
type Authenticator struct {
	path  string
	creds atomic.Pointer[[]credential]
	// lastUnknownLog and unknownSuppressed rate-limit the log of refused tokens.
	lastUnknownLog    atomic.Int64
	unknownSuppressed atomic.Int64
}

// LoadAuthenticator reads the tokens file at path. It refuses an unreadable, oversized or
// malformed file (unknown keys included), one anyone but the controller or root could rewrite,
// an empty list, a digest that is not 64 hex characters, a digest two callers share, a caller
// with no name or no scope, and an unknown scope: authentication that is on must never start
// admitting nobody, or a mistyped entry.
func LoadAuthenticator(path string) (*Authenticator, error) {
	a := &Authenticator{path: path}
	if err := a.Reload(); err != nil {
		return nil, err
	}
	return a, nil
}

// Reload reads the tokens file again; on an error the previous set stays in force.
func (a *Authenticator) Reload() error {
	creds, err := parseTokensFile(a.path)
	if err != nil {
		return err
	}
	a.creds.Store(&creds)
	return nil
}

func parseTokensFile(path string) ([]credential, error) {
	// Opened without following a link at its name and without blocking, and checked on the
	// descriptor: the file checked is the file read.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("read the api tokens file: %w", err)
	}
	defer f.Close()
	if err := checkTokensFileOwnership(path, f); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if n, err := buf.ReadFrom(io.LimitReader(f, MaxTokensFileBytes+1)); err != nil {
		return nil, fmt.Errorf("read the api tokens file: %w", err)
	} else if n > MaxTokensFileBytes {
		return nil, fmt.Errorf("the api tokens file %s is larger than %d bytes", path, MaxTokensFileBytes)
	}
	var tf tokensFile
	dec := yaml.NewDecoder(&buf)
	dec.KnownFields(true)
	if err := dec.Decode(&tf); err != nil {
		return nil, fmt.Errorf("parse the api tokens file %s: %w", path, err)
	}
	if len(tf.Tokens) == 0 {
		return nil, fmt.Errorf("the api tokens file %s lists no tokens", path)
	}
	seen := map[[sha256.Size]byte]string{}
	out := make([]credential, 0, len(tf.Tokens))
	for i, t := range tf.Tokens {
		if strings.TrimSpace(t.Caller) == "" {
			return nil, fmt.Errorf("api tokens file %s: entry %d has no caller", path, i)
		}
		raw, err := hex.DecodeString(strings.TrimSpace(t.SHA256))
		if err != nil || len(raw) != sha256.Size {
			return nil, fmt.Errorf("api tokens file %s: caller %q: sha256 must be 64 hex characters", path, t.Caller)
		}
		var d [sha256.Size]byte
		copy(d[:], raw)
		if prev, dup := seen[d]; dup {
			return nil, fmt.Errorf("api tokens file %s: callers %q and %q share one token", path, prev, t.Caller)
		}
		seen[d] = t.Caller
		if len(t.Scopes) == 0 {
			return nil, fmt.Errorf("api tokens file %s: caller %q has no scopes", path, t.Caller)
		}
		scopes := map[Scope]bool{}
		for _, s := range t.Scopes {
			switch Scope(s) {
			case ScopeJobs, ScopeMetrics, ScopeAdmin, ScopeRead, ScopeStatus, ScopeStop, ScopeConsolidate:
				scopes[Scope(s)] = true
			default:
				return nil, fmt.Errorf("api tokens file %s: caller %q: unknown scope %q (want jobs, read, status, metrics, stop, consolidate or admin)", path, t.Caller, s)
			}
		}
		if scopes[ScopeConsolidate] && len(scopes) > 1 {
			return nil, fmt.Errorf("api tokens file %s: caller %q: the consolidate scope stands alone", path, t.Caller)
		}
		if t.NamesActors && !scopes[ScopeJobs] && !scopes[ScopeAdmin] {
			return nil, fmt.Errorf("api tokens file %s: caller %q: names_actors needs the jobs or admin scope", path, t.Caller)
		}
		if len(t.ResubmitActors) > 0 && !t.NamesActors {
			return nil, fmt.Errorf("api tokens file %s: caller %q: resubmit_actors needs names_actors", path, t.Caller)
		}
		for _, a := range t.ResubmitActors {
			if !validActor(a) {
				return nil, fmt.Errorf("api tokens file %s: caller %q: resubmit_actors: %q is not an actor's name", path, t.Caller, a)
			}
		}
		out = append(out, credential{caller: t.Caller, digest: d, scopes: scopes, namesActors: t.NamesActors, resubmitActors: t.ResubmitActors})
	}
	return out, nil
}

// checkTokensFileOwnership refuses a tokens file someone other than the controller could
// rewrite: not a regular file, group- or world-writable, owned by a uid that is neither the
// controller's nor root's, or in a directory its group or others can write (they could replace
// it). It holds only digests, but whoever edits it can mint an admin token. f is the open file:
// the descriptor is what is checked.
func checkTokensFileOwnership(path string, f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("read the api tokens file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("the api tokens file %s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("the api tokens file %s is group- or world-writable (mode %#o); chmod go-w it", path, perm)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if uid := int(st.Uid); uid != 0 && uid != os.Getuid() {
			return fmt.Errorf("the api tokens file %s is owned by uid %d, not the controller (uid %d) or root", path, uid, os.Getuid())
		}
	}
	// The directory is checked through its own descriptor: whoever owns it, or can write it,
	// could replace the file.
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("read the api tokens file's directory: %w", err)
	}
	defer d.Close()
	dir, err := d.Stat()
	if err != nil {
		return fmt.Errorf("read the api tokens file's directory: %w", err)
	}
	if perm := dir.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("the api tokens file %s is in a group- or world-writable directory (mode %#o): another user could replace it", path, perm)
	}
	if st, ok := dir.Sys().(*syscall.Stat_t); ok {
		if uid := int(st.Uid); uid != 0 && uid != os.Getuid() {
			return fmt.Errorf("the api tokens file %s is in a directory owned by uid %d, not the controller (uid %d) or root: its owner could replace it", path, uid, os.Getuid())
		}
	}
	return nil
}

// authenticate returns the credential whose digest matches token, comparing every entry in
// constant time whatever matched before, so the time taken says nothing about which matched.
func (a *Authenticator) authenticate(token string) *credential {
	creds := a.creds.Load()
	if creds == nil || token == "" {
		return nil
	}
	d := sha256.Sum256([]byte(token))
	var match *credential
	for i := range *creds {
		c := &(*creds)[i]
		if subtle.ConstantTimeCompare(d[:], c.digest[:]) == 1 {
			match = c
		}
	}
	return match
}

func (c *credential) principal() principal {
	return principal{caller: c.caller, admin: c.scopes[ScopeAdmin], read: c.scopes[ScopeRead], passesOnly: c.scopes[ScopeConsolidate], mayName: c.namesActors, resubmitActors: c.resubmitActors}
}

func (c *credential) allows(s Scope) bool { return c.scopes[ScopeAdmin] || c.scopes[s] }

// RouteScope is the scope a request needs. Any route not named here is admin: a route added
// later fails closed.
func RouteScope(method, path string) Scope {
	switch {
	case path == "/healthz":
		return scopeOpen
	case (method == http.MethodGet || method == http.MethodHead) && (path == "/admin/backend-health" || path == "/health"):
		return scopeOpen
	case method == http.MethodPost && path == "/admin/fleet/stop",
		(method == http.MethodGet || method == http.MethodHead) && path == "/admin/fleet":
		return ScopeStop
	case path == "/metrics":
		return ScopeMetrics
	case path == "/jobs" || strings.HasPrefix(path, "/jobs/"):
		return ScopeJobs
	}
	return ScopeAdmin
}

// allowsReadOnly reports whether a read or status scope lets the credential call the route.
func (c *credential) allowsReadOnly(method, path string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	switch path {
	case "/jobs", "/jobs/{id}/tool-calls":
		return c.scopes[ScopeRead]
	case "/admin/queue-summary", "/admin/fleet":
		return c.scopes[ScopeRead] || c.scopes[ScopeStatus]
	}
	return false
}

// allowsPasses reports whether the consolidate scope lets the credential call the route; which
// jobs it then reaches is the handlers' rule.
func (c *credential) allowsPasses(method, path string) bool {
	if !c.scopes[ScopeConsolidate] {
		return false
	}
	switch path {
	case "/jobs":
		return method == http.MethodGet || method == http.MethodHead || method == http.MethodPost
	case "/jobs/{id}", "/jobs/{id}/tool-calls":
		return method == http.MethodGet || method == http.MethodHead
	}
	return false
}

type callerKey struct{}

// principal is the authenticated identity a request carries.
type principal struct {
	caller  string
	admin   bool
	read    bool
	authOff bool   // the API is served without authentication: every job is every request's
	mayName bool   // the token may name an actor
	actor   string // the actor this request is for, "" for none
	// passesOnly: scope consolidate: memory passes, and no other job.
	passesOnly bool
	// resubmitActors: named as the actor, these may resubmit any run of the caller's.
	resubmitActors []string
}

// ActorHeader names the actor a request is made for.
const ActorHeader = "On-Behalf-Of"

// maxActorLen bounds an actor's name.
const maxActorLen = 128

// withActor gives p the actor r names: false, with the answer written, when the token may not
// name one or the header is not one name of printable ASCII.
func withActor(w http.ResponseWriter, r *http.Request, p *principal) bool {
	got, present := r.Header[ActorHeader]
	if !present {
		return true
	}
	if !p.mayName && !p.authOff {
		log.Printf("api: caller %q may not name an actor (%q %q)", p.caller, r.Method, r.URL.Path)
		http.Error(w, "the token may not name an actor", http.StatusForbidden)
		return false
	}
	if len(got) != 1 || !validActor(got[0]) {
		http.Error(w, ActorHeader+" must be one name of at most "+strconv.Itoa(maxActorLen)+" printable characters, no space or comma", http.StatusBadRequest)
		return false
	}
	p.actor = got[0]
	return true
}

// validActor is one name of printable ASCII. A comma is refused: HTTP may join a repeated
// header into one value with commas.
func validActor(a string) bool {
	return a != "" && len(a) <= maxActorLen &&
		strings.IndexFunc(a, func(c rune) bool { return c < '!' || c > '~' || c == ',' }) < 0
}

// actorFrom returns the actor the request is for, or "".
func actorFrom(ctx context.Context) string {
	p, _ := principalFrom(ctx)
	return p.actor
}

// CallerFrom returns the authenticated caller, or "" with auth off or on an open route.
func CallerFrom(ctx context.Context) string {
	if p, ok := ctx.Value(callerKey{}).(principal); ok {
		return p.caller
	}
	return ""
}

func principalFrom(ctx context.Context) (principal, bool) {
	p, ok := ctx.Value(callerKey{}).(principal)
	return p, ok
}

// mayAccessJob reports whether the request may read or cancel a job submitted by submittedBy for
// the actor onBehalfOf. A request that names an actor reaches that actor's jobs only. Beyond that:
// everything with auth off (the explicit auth-off principal) and for admin, otherwise only the
// caller's own jobs, and only those for the actor it named (none when it named none). A request
// with no principal at all (a route reached without the handler NewHandler builds) may access
// nothing.
func mayAccessJob(ctx context.Context, submittedBy, onBehalfOf string) bool {
	p, ok := principalFrom(ctx)
	// a passes-only token is judged by the job's purpose (mayReadJob), never by who submitted it
	if !ok || p.passesOnly || (p.actor != "" && p.actor != onBehalfOf) {
		return false
	}
	return p.authOff || p.admin || (p.caller != "" && p.caller == submittedBy && p.actor == onBehalfOf)
}

// mayReadJob reports whether the request may read j: mayAccessJob's rule, and for a passes-only
// token every memory pass and no other job.
func mayReadJob(ctx context.Context, j *store.Job) bool {
	if p, ok := principalFrom(ctx); ok && p.passesOnly {
		return p.actor == "" && j.Purpose != ""
	}
	return mayAccessJob(ctx, j.SubmittedBy, j.OnBehalfOf)
}

// mayResubmit reports whether the request may resubmit such a job: one it may access, or any
// job of the caller's when the actor it names is one of the token's resubmit_actors.
func mayResubmit(ctx context.Context, submittedBy, onBehalfOf string) bool {
	if mayAccessJob(ctx, submittedBy, onBehalfOf) {
		return true
	}
	p, ok := principalFrom(ctx)
	return ok && p.caller != "" && p.caller == submittedBy && p.actor != "" && slices.Contains(p.resubmitActors, p.actor)
}

// listFilter narrows f to what GET /jobs may show the request, by mayAccessJob's rule; a read
// token that names no actor lists every job. false for a request with no principal: it lists
// nothing.
func listFilter(ctx context.Context, f *store.ListFilter) bool {
	p, ok := principalFrom(ctx)
	if !ok {
		return false
	}
	if p.passesOnly {
		f.PassesOnly = true
		return true
	}
	if p.actor != "" {
		f.OnBehalfOf = &p.actor
	}
	if p.authOff || p.admin || p.read {
		return true
	}
	f.SubmittedBy, f.OnBehalfOf = p.caller, &p.actor
	return true
}

// mayListJob reports whether GET /jobs would list j to this request: listFilter's rule.
func mayListJob(ctx context.Context, j *store.Job) bool {
	p, ok := principalFrom(ctx)
	if !ok || p.passesOnly || (p.actor != "" && p.actor != j.OnBehalfOf) {
		return false
	}
	return p.authOff || p.admin || p.read || mayAccessJob(ctx, j.SubmittedBy, j.OnBehalfOf)
}

// authOffPrincipal is every request's principal when the API is served without authentication.
var authOffPrincipal = principal{authOff: true}

// withAuthOff gives every request the auth-off principal.
func withAuthOff(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := authOffPrincipal
		if !withActor(w, r, &p) {
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, p)))
	})
}

const realm = `Bearer realm="orchestrator"`

// Middleware puts next behind the bearer tokens: 401 for a missing or unknown token, 403 for a
// valid one without the route's scope. On an open route a valid token still names the caller
// (an admin sees the backend health's error text); an invalid one is ignored there. The scope is
// the route's next would serve: when next is a ServeMux, the pattern it matches (so a path that
// cleans or redirects to another route is judged as that route), else the cleaned path.
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route := routePath(next, r)
		need := RouteScope(r.Method, route)
		token, hasToken := bearerToken(r)
		if need == scopeOpen {
			if hasToken {
				if c := a.authenticate(token); c != nil {
					r = r.WithContext(context.WithValue(r.Context(), callerKey{}, c.principal()))
				}
			}
			next.ServeHTTP(w, r)
			return
		}
		if !hasToken {
			w.Header().Set("WWW-Authenticate", realm)
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		c := a.authenticate(token)
		if c == nil {
			a.logUnknownToken(r)
			w.Header().Set("WWW-Authenticate", realm+`, error="invalid_token"`)
			http.Error(w, "invalid bearer token", http.StatusUnauthorized)
			return
		}
		if !c.allows(need) && !c.allowsReadOnly(r.Method, route) && !c.allowsPasses(r.Method, route) {
			log.Printf("api: caller %q lacks scope %s for %q %q", c.caller, need, r.Method, r.URL.Path)
			http.Error(w, fmt.Sprintf("the token lacks the %s scope", need), http.StatusForbidden)
			return
		}
		p := c.principal()
		if !withActor(w, r, &p) {
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, p)))
	})
}

// routePath is the path the route r reaches is registered under: the matched pattern's path when
// next is a ServeMux ("" for none: no route, judged admin), else r's cleaned path.
func routePath(next http.Handler, r *http.Request) string {
	if mux, ok := next.(*http.ServeMux); ok {
		_, pattern := mux.Handler(r)
		if _, p, found := strings.Cut(pattern, " "); found {
			pattern = p
		}
		return pattern
	}
	return path.Clean("/" + r.URL.Path)
}

// unknownTokenLogEvery bounds the log of refused unknown tokens: a client hammering with a bad
// token gets one line per interval, with the count of the ones not logged.
const unknownTokenLogEvery = 10 * time.Second

func (a *Authenticator) logUnknownToken(r *http.Request) {
	now := time.Now().UnixNano()
	last := a.lastUnknownLog.Load()
	if now-last < int64(unknownTokenLogEvery) || !a.lastUnknownLog.CompareAndSwap(last, now) {
		a.unknownSuppressed.Add(1)
		return
	}
	log.Printf("api: refused an unknown token for %q %q from %q (%d more since the last line)", r.Method, r.URL.Path, r.RemoteAddr, a.unknownSuppressed.Swap(0))
}

func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	const prefix = "bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", false
	}
	tok := strings.TrimSpace(h[len(prefix):])
	return tok, tok != ""
}
