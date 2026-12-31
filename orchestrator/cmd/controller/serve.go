// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	osexec "os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/homelab-next/homelab-next/orchestrator/internal/api"
	"github.com/homelab-next/homelab-next/orchestrator/internal/backends"
	"github.com/homelab-next/homelab-next/orchestrator/internal/config"
	"github.com/homelab-next/homelab-next/orchestrator/internal/events"
	"github.com/homelab-next/homelab-next/orchestrator/internal/fleetstop"
	"github.com/homelab-next/homelab-next/orchestrator/internal/metrics"
	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/queue"
	"github.com/homelab-next/homelab-next/orchestrator/internal/recall"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runauth"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runspend"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// tickInterval is how often the scheduler runs an admission pass.
const tickInterval = time.Second

// shutdownGrace bounds the API's drain at a stop; running jobs are cancelled after it.
const shutdownGrace = 30 * time.Second

// serveHooks are a test's seams; nil in the command.
type serveHooks struct {
	// listener, when set, is served instead of listening on http_addr (which NewServer still
	// checks).
	listener net.Listener
	// signals, when set, replaces the process's SIGHUP, SIGTERM and SIGINT.
	signals chan os.Signal
	// server, when set, is given the API's server before it serves.
	server func(*http.Server)
	// reloaded, when set, is called after each SIGHUP's reload with its error.
	reloaded func(error)
	// signalsCaught, when set, is called once the signals are caught, before anything else.
	signalsCaught func()
	// admissionStopped, when set, is called at a stop once admission has ended, before the API
	// drains.
	admissionStopped func()
	// hostRoot, when set, is where unisolatedServe looks for agent units and users ("" is /).
	hostRoot string
}

// reportCatchUpEvery is how often the serving controller looks for finished runs that never reached
// their report. A var so a test can shorten it.
var reportCatchUpEvery = time.Hour

// serve is `controller serve`: load the site, open the database (refusing a pending migration
// unless --migrate-backup takes a backup first), build the pool, the runner, the scheduler and the
// API, and serve until SIGTERM or SIGINT. SIGHUP reloads the API's tokens file.
func serve(args []string, stderr io.Writer, hooks *serveHooks) int {
	if hooks == nil {
		hooks = &serveHooks{}
	}
	// The signals are caught before anything else happens: a SIGHUP's default action ends the
	// process, which must never happen in the middle of a migration. One that arrives early waits
	// in the channel and is handled once the controller serves (a SIGTERM then stops it at once).
	sigs := hooks.signals
	if sigs == nil {
		sigs = make(chan os.Signal, 4)
		signal.Notify(sigs, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
		defer signal.Stop(sigs)
	}
	if hooks.signalsCaught != nil {
		hooks.signalsCaught()
	}
	fs := flag.NewFlagSet("controller serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "the controller's configuration (required)")
	backup := fs.String("migrate-backup", "", "when the database needs a migration: back it up to this new file (in an owner-only directory) and migrate behind it")
	migrateOnly := fs.Bool("migrate-only", false, "open the database (migrating it behind --migrate-backup when it needs it), then exit without serving")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "controller serve: unexpected arguments")
		return exitUsage
	}
	lg := log.New(stderr, "", log.LstdFlags|log.LUTC)
	// Not dumpable: another process of the same user (a session) cannot read this process's
	// environment, memory or descriptors through /proc, nor attach to it. A session's own exec
	// resets the flag for itself.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		lg.Printf("controller: PR_SET_DUMPABLE 0: %v", err)
		return exitProblem
	}

	var cfg config.Config
	var s *site
	var dbPath string
	if *migrateOnly {
		// --migrate-only needs what it takes to open the store and nothing a serving controller
		// needs: not the events token (a systemd credential that exists only inside the unit), the
		// tokens file, the listeners, the runner or the profiles. A normal serve still checks all of it.
		c, dir, err := loadStoreConfig(*cfgPath)
		if err != nil {
			lg.Printf("controller: %s", oneLine(err.Error()))
			if isUnreadable(err) {
				return exitUsage
			}
			return exitProblem
		}
		cfg = c
		if cfg.DBPath == "" {
			lg.Printf("controller: db_path is required")
			return exitProblem
		}
		dbPath = resolveIn(dir, cfg.DBPath)
	} else {
		var problems []error
		s, problems = loadSite(*cfgPath)
		if len(problems) > 0 {
			code := exitProblem
			for _, p := range problems {
				lg.Printf("controller: %s", oneLine(p.Error()))
				if isUnreadable(p) {
					code = exitUsage
				}
			}
			return code
		}
		for _, n := range s.notes {
			lg.Printf("controller: note: %s", n)
		}
		cfg = s.cfg
		if s.runner == nil {
			lg.Printf("controller: runner.kind is not set: there is no runner to serve with")
			return exitProblem
		}
		if err := unisolatedServe(cfg, hooks.hostRoot); err != nil {
			lg.Printf("controller: %v", err)
			return exitProblem
		}
		if s.profiles != nil {
			if problems := unitLauncherProblems(cfg, s.profiles.All(), true); len(problems) > 0 {
				for _, p := range problems {
					lg.Printf("controller: %s", oneLine(p.Error()))
				}
				return exitProblem
			}
		}
		if cfg.DBPath == "" {
			lg.Printf("controller: db_path is required")
			return exitProblem
		}
		dbPath = s.path(cfg.DBPath)
	}

	// A stop asked for during the start ends it at the next step, before anything is served: the
	// one step it waits for is the migration, whose transaction a kill could not tear anyway.
	var heldHUPs int
	if interrupted(sigs, &heldHUPs, lg) {
		if *migrateOnly {
			// its caller reads 0 as "the database is at the current schema"
			lg.Printf("controller: --migrate-only: stopped before the database was opened; nothing was migrated")
			return exitProblem
		}
		return exitOK // a stop asked for is no failure
	}
	st, releaseLock, code := openStore(dbPath, *backup, lg)
	if st == nil {
		return code
	}
	defer func() {
		st.Close()
		releaseLock()
	}()
	if *migrateOnly {
		lg.Printf("controller: --migrate-only: the database is at the current schema; not serving")
		return exitOK
	}
	if interrupted(sigs, &heldHUPs, lg) {
		return exitOK // a stop asked for is no failure
	}

	var sender *events.OutboxSender
	if cfg.Events.ForwarderURL != "" {
		token := ""
		if cfg.Events.TokenEnv != "" {
			token = os.Getenv(cfg.Events.TokenEnv)
		}
		if cfg.Events.TokenFile != "" {
			b, err := os.ReadFile(cfg.Events.TokenFile)
			token = strings.TrimSpace(string(b))
			if err != nil || token == "" {
				lg.Printf("controller: events.token_file %s: unreadable or empty", cfg.Events.TokenFile)
				return exitProblem
			}
		}
		var err error
		sender, err = events.NewOutboxSender(events.Config{URL: cfg.Events.ForwarderURL, BearerToken: token}, st, 0)
		if err != nil {
			lg.Printf("controller: events: %v", err)
			return exitProblem
		}
		source := cfg.Events.Source
		if source == "" {
			source = events.DefaultSource
		}
		st.EnableOutbox(queue.OutboxEventBuilder(source, cfg.Events.GatewayTagPrefix), cfg.Events.QueueSize, sender.Nudge)
	}
	if requeued, failed, err := st.ReconcileOrphans(); err != nil {
		lg.Printf("controller: reconcile the jobs a restart left: %v", err)
		return exitProblem
	} else if requeued+failed > 0 {
		lg.Printf("controller: after a restart: %d admitted jobs back to the queue, %d unfinished jobs failed", requeued, failed)
	}

	// a run a previous controller left (its unit, its inputs, its outputs) goes before any job is
	// admitted (ADR-0051 step 4); a run that cannot be cleared is logged and blocks nothing
	_ = sweepRuns(s.runner, lg.Printf)
	pool, err := buildPool(cfg, s.runner, st, st)
	if err != nil {
		lg.Printf("controller: backends: %v", err)
		return exitProblem
	}
	pool.Log = lg.Printf
	if err := pool.RestoreDrains(); err != nil {
		lg.Printf("controller: restore the operators' drains: %v", err)
		return exitProblem
	}

	orphanGrace := time.Duration(cfg.OrphanGraceSeconds) * time.Second
	if cfg.OrphanGraceSeconds < 0 {
		orphanGrace = -1
	}
	fleet := fleetstop.New(cfg.FleetStopFile, st.FleetFlag())
	if cfg.FleetStopFile == "" {
		lg.Printf("controller: note: no fleet_stop_file: the fleet stop has its stop flag only, no switch on this host")
	}
	for _, h := range fleet.State().HeldBy {
		lg.Printf("controller: the fleet is stopped: %s (%s)", h.Switch, h.Reason)
	}
	maxFacts, maxFactChars := cfg.ReferenceFactsLimits()
	keys, err := runauth.Load(cfg.RunTokens, os.LookupEnv)
	if err != nil {
		lg.Printf("controller: %v", err)
		return exitProblem
	}
	s.tokens.SetKeys(keys)
	var usage queue.UsageReader
	if u := cfg.RunUsage; u != nil {
		key, err := runauth.Read(u.Key, os.LookupEnv)
		if err != nil {
			lg.Printf("controller: run_usage.key: %v", err)
			return exitProblem
		}
		usage = runspend.NewClient(u.GatewayURL, string(key))
	}
	var waker *recall.Waker
	if r := cfg.Recall; r != nil {
		if err := st.EnableRecall(); err != nil {
			lg.Printf("controller: recall: %v", err)
			return exitProblem
		}
		waker = &recall.Waker{Source: recall.Socket(r.BrokerSocket), Store: st, Now: time.Now, Log: lg.Printf}
		waker.Fleet = fleet
	}
	var recalls queue.RecallSource
	if waker != nil {
		recalls = waker
	}
	packs, packAgent := newPacks(cfg, lg.Printf)
	reports := newReporting(cfg, st, lg.Printf)
	sch, err := queue.New(queue.Config{
		Reports: reports,
		Recall:  recalls, Packs: packs, PackAgent: packAgent, PackKeepDays: packKeepDays(cfg),
		Fleet: fleet, Tokens: s.tokens, Usage: usage,
		Store: st, Pool: pool, Profiles: s.profiles, Lessons: s.lessons, Contracts: s.contracts, Acceptance: s.acceptance, Grants: s.catalog,
		KeyringDir: s.path(cfg.KeyringDir), ProfileSystems: s.profileSystems, RunbooksFull: cfg.RunbooksFullCount(),
		MemoryIndexDir: s.path(cfg.MemoryIndexDir), MemoryIndexUID: cfg.MemoryIndexUID,
		ReferenceFactsFile: s.path(cfg.ReferenceFactsFile), ReferenceFactsAgents: cfg.ReferenceFactsAgents, MaxFacts: maxFacts, MaxFactChars: maxFactChars,
		Concurrency: max(cfg.Concurrency, 1), UsageDir: filepath.Join(filepath.Dir(dbPath), "usage"),
		TreeRoot: cfg.TreeRoot, FindingsRecordOnly: cfg.FindingsCheck == config.FindingsRecord,
		GatewayTagPrefix: cfg.Events.GatewayTagPrefix, OrphanGrace: orphanGrace, Log: lg.Printf,
	})
	if err != nil {
		lg.Printf("controller: scheduler: %v", err)
		return exitProblem
	}

	var auth *api.Authenticator
	if cfg.APIAuth.On() {
		if auth, err = api.LoadAuthenticator(s.path(cfg.APIAuth.TokensFile)); err != nil {
			lg.Printf("controller: api_auth.tokens_file: %v", err)
			return exitProblem
		}
	}
	served := apiConfig(s, st, sch, pool, sender, auth, lg)
	if waker != nil {
		served.Recall = waker
	}
	srv, err := api.NewServer(cfg.HTTPAddr, served)
	if err != nil {
		lg.Printf("controller: api: %v", err)
		return exitProblem
	}
	if hooks.server != nil {
		hooks.server(srv)
	}
	ln := hooks.listener
	if ln == nil {
		if ln, err = net.Listen("tcp", srv.Addr); err != nil {
			lg.Printf("controller: listen: %v", err)
			return exitProblem
		}
	}

	// Two lifetimes: admission ends first, at a stop, so no new session starts while the API
	// drains; the running jobs (and the prober) end after it.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	admit, stopAdmitting := context.WithCancel(ctx)
	defer stopAdmitting()
	go pool.RunHealthProber(ctx, time.Duration(cfg.BackendHealthIntervalSeconds)*time.Second)
	if waker != nil {
		waker.Known = sch.HasProfile
		every := cmp.Or(cfg.Recall.TickSeconds, config.DefaultRecallTick)
		go waker.Run(admit, time.Duration(every)*time.Second)
	}
	var periodic sync.WaitGroup
	if reports != nil {
		// what a stopped controller missed (ADR-0068 decision 9), and the records' retention
		if _, err := reports.CatchUp(); err != nil {
			lg.Printf("controller: run reports: %v", err)
		}
		periodic.Add(2)
		go func() { defer periodic.Done(); reports.RunCatchUp(admit, reportCatchUpEvery) }()
		go func() { defer periodic.Done(); reports.RunRetire(admit, 24*time.Hour) }()
	}
	schedDone := make(chan struct{})
	go func() { defer close(schedDone); sch.RunAdmitting(admit, ctx, tickInterval) }()
	if cfg.RunUsage != nil {
		every := cmp.Or(cfg.RunUsage.IntervalSeconds, config.DefaultRunUsageInterval)
		go sch.RunBackstop(ctx, time.Duration(every)*time.Second)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	lg.Printf("controller: serving on %s (%d profiles, auth %v)", ln.Addr(), len(s.profiles.All()), auth != nil)

	// a stop asked for during the start skips the loop and takes the ordinary stop below; nothing
	// is sent back into the signal channel, which could block on a full or unbuffered one
	stopNow := interrupted(sigs, &heldHUPs, lg)
	for ; heldHUPs > 0 && !stopNow; heldHUPs-- { // a reload asked for during the start happens now
		select {
		case sigs <- syscall.SIGHUP:
		default:
		}
	}
	code = exitOK
loop:
	for !stopNow {
		select {
		case err := <-serveErr:
			lg.Printf("controller: api: %v", err)
			code = exitProblem
			break loop
		case sig := <-sigs:
			if sig != syscall.SIGHUP {
				lg.Printf("controller: %v: stopping", sig)
				break loop
			}
			err := errors.New("authentication is off: no tokens file to reload")
			if auth != nil {
				err = auth.Reload()
			}
			if err != nil {
				lg.Printf("controller: SIGHUP: the tokens file was not reloaded, the previous tokens stay: %v", err)
			} else {
				lg.Printf("controller: SIGHUP: the tokens file was reloaded")
			}
			if hooks.reloaded != nil {
				hooks.reloaded(err)
			}
		}
	}
	stopAdmitting()
	if hooks.admissionStopped != nil {
		hooks.admissionStopped()
	}
	sctx, scancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer scancel()
	if err := srv.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		lg.Printf("controller: api shutdown: %v", err)
	}
	cancel()
	<-schedDone
	if reports != nil {
		periodic.Wait()
		reports.Stop() // before the store is closed
	}
	if sender != nil {
		sender.Close(sctx)
	}
	return code
}

// interrupted drains the signals that arrived during the start: a SIGTERM or SIGINT reports true
// (the start ends there), a SIGHUP is counted in held, to be delivered once the controller serves.
func interrupted(sigs chan os.Signal, held *int, lg *log.Logger) bool {
	for {
		select {
		case sig := <-sigs:
			if sig == syscall.SIGHUP {
				*held++
				continue
			}
			lg.Printf("controller: %v during the start: stopping before serving", sig)
			return true
		default:
			return false
		}
	}
}

// openStore opens the database at path. A database whose schema must change is refused
// (exitBackupRequired, naming the pending steps) unless backup names a new file: then, under the
// instance lock, the backup is written and verified, and the database migrated behind it. It
// returns the store and the release of the lock it holds, or a nil store and an exit status.
func openStore(path, backup string, lg *log.Logger) (*store.Store, func(), int) {
	none := func() {}
	pending, err := store.PendingMigrations(path)
	if err != nil {
		lg.Printf("controller: the database: %v", err)
		return nil, none, exitProblem
	}
	if len(pending) == 0 {
		if backup != "" {
			lg.Printf("controller: note: no migration is pending; --migrate-backup takes no backup")
		}
		st, err := store.Open(path)
		if err != nil {
			return nil, none, storeRefusal(err, lg)
		}
		return st, none, exitOK
	}
	if backup == "" {
		lg.Printf("controller: the database needs a migration (%s): take its backup and migrate with --migrate-backup PATH, a new file in a directory only the service's user can write; until then the controller does not start",
			strings.Join(pending, "; "))
		return nil, none, exitBackupRequired
	}
	lock, err := store.LockInstance(path)
	if err != nil {
		lg.Printf("controller: the database's instance lock: %v", err)
		return nil, none, exitProblem
	}
	if err := store.BackupForMigration(path, backup); err != nil {
		lock.Release()
		lg.Printf("controller: the migration's backup: %v", err)
		return nil, none, exitProblem
	}
	st, err := store.OpenWith(path, store.Options{MigrationBackup: backup, Lock: lock})
	if err != nil {
		lock.Release()
		return nil, none, storeRefusal(err, lg)
	}
	lg.Printf("controller: the database was migrated (%s) behind the backup %s; keep it, owner-only, until this release has run", strings.Join(pending, "; "), backup)
	return st, func() { lock.Release() }, exitOK
}

// storeRefusal logs why the store refused the database and returns the exit status.
func storeRefusal(err error, lg *log.Logger) int {
	switch {
	case errors.Is(err, store.ErrBackupRequired):
		lg.Printf("controller: %v: start once with --migrate-backup PATH", err)
		return exitBackupRequired
	case errors.Is(err, store.ErrDatabasePermissions):
		lg.Printf("controller: %v: make the database and its -wal and -shm files owner-only (chmod 0600)", err)
	default:
		lg.Printf("controller: the database: %v", err)
	}
	return exitProblem
}

// apiConfig wires the API to the scheduler, the pool and the store. The API imports neither the
// scheduler nor the pool: each route takes a function.
func apiConfig(s *site, st *store.Store, sch *queue.Scheduler, pool *backends.Policy, sender *events.OutboxSender, auth *api.Authenticator, lg *log.Logger) api.Config {
	cfg := s.cfg
	c := api.Config{
		Store: st, AgentKnown: sch.HasProfile, PassReady: sch.PassReady, Auth: auth, Unauthenticated: auth == nil, Pprof: cfg.APIPprof,
		MaxUnfinishedPerCaller: cfg.APIMaxUnfinishedPerCaller,
		CancelRun:              sch.CancelRun,
		LoadedRevision:         sch.LoadedRevision,
		ReloadProfiles: func() error {
			reg, err := profile.LoadRegistry(s.path(cfg.ProfilesDir), s.opts)
			if err != nil {
				return err
			}
			if err := reg.CheckGrants(s.catalog); err != nil {
				return err
			}
			// a reloaded set is held to the selection as the first one was: every profile has
			// a runner (nothing under runner.kind exec or agent, where each has that one)
			if problems, _ := selectionProblems(cfg, reg.All()); len(problems) > 0 {
				return errors.Join(problems...)
			}
			sch.SetProfiles(reg)
			lg.Printf("controller: profiles reloaded: %d", len(reg.All()))
			return nil
		},
		BackendEligibility: func(backend string) ([]api.BackendEligibilityEntry, error) {
			entries, err := sch.BackendEligibility(backend)
			if errors.Is(err, queue.ErrBackendNotConfigured) {
				return nil, api.ErrBackendNotFound
			}
			if err != nil {
				return nil, err
			}
			out := make([]api.BackendEligibilityEntry, len(entries))
			for i, e := range entries {
				out[i] = api.BackendEligibilityEntry(e)
			}
			return out, nil
		},
		BackendHealth: func(full bool) any {
			snap := pool.HealthSnapshot()
			if !full {
				for i := range snap {
					snap[i] = snap[i].Redacted()
				}
			}
			return snap
		},
		BackendDrain: func(name string, drain bool) (any, error) {
			status, err := pool.SetDrained(name, drain)
			if errors.Is(err, backends.ErrUnknownBackend) {
				return nil, api.ErrBackendNotFound
			}
			return status, err
		},
		BackendInFlight: func() any { return pool.InFlightSnapshot() },
		Metrics:         metricsWriter(sch, pool, st, sender, lg),
	}
	// a nil *queue.Fleet must not become a non-nil api.Fleet
	if f := sch.Fleet(); f != nil {
		c.Fleet = f
	}
	if cmd := cfg.BackendStatusCommand; len(cmd) > 0 {
		c.BackendStatus = func(ctx context.Context) ([]byte, error) { return runStatusCommand(ctx, cmd) }
	}
	return c
}

// statusTimeout and statusMaxBytes bound the backend status command.
const (
	statusTimeout  = 30 * time.Second
	statusMaxBytes = 1 << 20
)

// runStatusCommand runs the site's backend status command (argv, no shell) and returns its stdout.
func runStatusCommand(ctx context.Context, argv []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, statusTimeout)
	defer cancel()
	cmd := osexec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	// A scrubbed environment, as facts commands get: the controller's own (the events token among
	// it) is not handed to a fresh, dumpable child that same-uid sessions can read.
	cmd.Env = profile.FactsCommand{}.Environ(os.Environ())
	out := &limitedBuffer{max: statusMaxBytes}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	if out.over {
		return nil, fmt.Errorf("the status command's output is larger than %d bytes", statusMaxBytes)
	}
	return out.buf, nil
}

type limitedBuffer struct {
	buf  []byte
	max  int
	over bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - len(l.buf); len(p) > room {
		l.buf = append(l.buf, p[:max(room, 0)]...)
		l.over = true
		return len(p), nil
	}
	l.buf = append(l.buf, p...)
	return len(p), nil
}

// metricsWriter is writeMetrics bound to this controller, with the one tool run cache all its
// scrapes share.
func metricsWriter(sch *queue.Scheduler, pool *backends.Policy, st *store.Store, sender *events.OutboxSender, lg *log.Logger) func(io.Writer) error {
	tools := &toolRuns{read: st.EachFinishedToolRun, prompts: st.LargestPrompts, acceptances: st.EachFinishedAcceptance, now: time.Now, logf: lg.Printf}
	return func(w io.Writer) error { return writeMetrics(w, sch, pool, st, sender, tools) }
}

// writeMetrics writes GET /metrics: the scheduler's totals, each backend's health and load, each
// agent's runs by tool, and the event outbox.
func writeMetrics(w io.Writer, sch *queue.Scheduler, pool *backends.Policy, st *store.Store, sender *events.OutboxSender, tools *toolRuns) error {
	m := metrics.NewWriter(w)
	c := sch.Counters()
	m.Family(metrics.Name("jobs_admitted_total"), "counter", "Jobs admitted since the controller started.")
	m.Sample(metrics.Name("jobs_admitted_total"), float64(c.Admitted))
	m.Family(metrics.Name("jobs_finished_total"), "counter", "Jobs that reached each terminal state since the controller started.")
	for _, state := range store.AllStates {
		if n, ok := c.Finished[state]; ok {
			m.Sample(metrics.Name("jobs_finished_total"), float64(n), metrics.Label{Name: "state", Value: string(state)})
		}
	}
	// per agent, so an alert on a failed job can say whose it was (a job a dispatcher starts
	// leaves no failed unit behind for the host's own unit alerts to see)
	m.Family(metrics.Name("agent_jobs_failed_total"), "counter", "Jobs that ended failed since the controller started, by agent.")
	agents := make([]string, 0, len(c.FailedByAgent))
	for agent := range c.FailedByAgent {
		agents = append(agents, agent)
	}
	sort.Strings(agents)
	for _, agent := range agents {
		m.Sample(metrics.Name("agent_jobs_failed_total"), float64(c.FailedByAgent[agent]), metrics.Label{Name: "agent", Value: agent})
	}
	// how each agent's latest job ended, so a failure a later job answered is told from one nothing did
	// (the lab's invariant: no agent's latest job stays failed for 30 minutes)
	m.Family(metrics.Name("agent_last_job_failed"), "gauge", "1 when the agent's most recent finished job ended failed, 0 when it did not, since the controller started.")
	m.Family(metrics.Name("agent_last_job_finished_timestamp_seconds"), "gauge", "When the agent's most recent job finished (Unix seconds), since the controller started.")
	last := make([]string, 0, len(c.LastByAgent))
	for agent := range c.LastByAgent {
		last = append(last, agent)
	}
	sort.Strings(last)
	for _, agent := range last {
		l := c.LastByAgent[agent]
		m.Sample(metrics.Name("agent_last_job_failed"), metrics.Bool(l.Failed), metrics.Label{Name: "agent", Value: agent})
		m.Sample(metrics.Name("agent_last_job_finished_timestamp_seconds"), float64(l.At.Unix()), metrics.Label{Name: "agent", Value: agent})
	}
	tools.write(m)
	m.Family(metrics.Name("memory_index_left_out_total"), "counter", "Dispatches whose profile's memory index was left out since the controller started, by agent and reason.")
	left := slices.SortedFunc(maps.Keys(c.MemoryIndexLeftOut), func(a, b queue.MemoryLeftOut) int {
		return cmp.Or(cmp.Compare(a.Agent, b.Agent), cmp.Compare(a.Reason, b.Reason))
	})
	for _, k := range left {
		m.Sample(metrics.Name("memory_index_left_out_total"), float64(c.MemoryIndexLeftOut[k]),
			metrics.Label{Name: "agent", Value: k.Agent}, metrics.Label{Name: "reason", Value: k.Reason})
	}
	m.Family(metrics.Name("run_pack_left_out_total"), "counter", "Dispatches that got no run pack since the controller started, by agent and reason.")
	packless := slices.SortedFunc(maps.Keys(c.RunPackLeftOut), func(a, b queue.PackLeftOut) int {
		return cmp.Or(cmp.Compare(a.Agent, b.Agent), cmp.Compare(a.Reason, b.Reason))
	})
	for _, k := range packless {
		m.Sample(metrics.Name("run_pack_left_out_total"), float64(c.RunPackLeftOut[k]),
			metrics.Label{Name: "agent", Value: k.Agent}, metrics.Label{Name: "reason", Value: k.Reason})
	}
	if n, ok := sch.ReportCounters(); ok {
		m.Family(metrics.Name("run_report_total"), "counter", "Outcomes of finished runs' reports since the controller started, by agent, state and class.")
		for _, k := range slices.SortedFunc(maps.Keys(n.Reports), func(a, b queue.ReportCount) int {
			return cmp.Or(cmp.Compare(a.Agent, b.Agent), cmp.Compare(a.State, b.State), cmp.Compare(a.Class, b.Class))
		}) {
			m.Sample(metrics.Name("run_report_total"), float64(n.Reports[k]), metrics.Label{Name: "agent", Value: k.Agent},
				metrics.Label{Name: "state", Value: k.State}, metrics.Label{Name: "class", Value: k.Class})
		}
		m.Family(metrics.Name("run_retire_failed_total"), "counter", "Retention calls of the run records that failed since the controller started.")
		m.Sample(metrics.Name("run_retire_failed_total"), float64(n.RetireFailed))
	}
	m.Family(metrics.Name("backend_up"), "gauge", "Whether the backend's last health probe answered (1) or not (0).")
	m.Family(metrics.Name("backend_in_flight"), "gauge", "Sessions the controller has running on the backend.")
	for _, h := range pool.HealthSnapshot() {
		m.Sample(metrics.Name("backend_up"), metrics.Bool(h.Up), metrics.Label{Name: "backend", Value: h.Backend})
		m.Sample(metrics.Name("backend_in_flight"), float64(pool.InFlight(h.Backend)), metrics.Label{Name: "backend", Value: h.Backend})
	}
	if configured, readable, errs := sch.UsageReads(); configured {
		m.Family(metrics.Name("budget_usage_readable"), "gauge", "Whether run budgets are watched (1): the last reads of the gateway's usage records worked and the last run that did model work was in them; else 0.")
		m.Sample(metrics.Name("budget_usage_readable"), metrics.Bool(readable))
		m.Family(metrics.Name("budget_usage_read_errors_total"), "counter", "Reads of the gateway's usage records for run budgets that failed since the controller started.")
		m.Sample(metrics.Name("budget_usage_read_errors_total"), float64(errs))
		var gap float64
		if at := sch.UsageGap(); !at.IsZero() {
			gap = float64(at.Unix())
		}
		m.Family(metrics.Name("budget_usage_gap_timestamp_seconds"), "gauge", "When some run's usage was last not seen since the controller started (a failed read, records the gateway dropped, a run in none of them), in unix seconds; 0 for never.")
		m.Sample(metrics.Name("budget_usage_gap_timestamp_seconds"), gap)
	}
	if sender != nil {
		if n, err := st.OutboxLen(); err == nil {
			m.Family(metrics.Name("outbox_events"), "gauge", "Undelivered events in the durable outbox.")
			m.Sample(metrics.Name("outbox_events"), float64(n))
		}
		m.Family(metrics.Name("outbox_dropped_total"), "counter", "Events dropped because the outbox was full.")
		m.Sample(metrics.Name("outbox_dropped_total"), float64(st.OutboxDropped()))
	}
	return m.Err()
}
