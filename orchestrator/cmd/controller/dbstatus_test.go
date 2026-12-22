// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// withForwarder gives the site an events forwarder whose token file does not exist: the state
// outside the unit, where /run/credentials/<unit>/ is not there.
func withForwarder(s string) string {
	// a forwarder nothing dials: --migrate-only and db-status never reach it
	return s + "events: {forwarder_url: https://forwarder.example.test/events, token_file: /nonexistent/credentials/events-token}\n"
}

// staleDatabase makes a database at the current schema minus one index, so one migration is pending.
func staleDatabase(t *testing.T, dir string) string {
	t.Helper()
	db := filepath.Join(dir, "state", "controller.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateJob(&store.Job{RunID: "r1", AgentKey: "collector", Priority: 50, State: store.StateDone}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	dropIndex(t, db)
	return db
}

// serve --migrate-only does not need the events token: with its file missing it migrates, while a
// normal serve in the same condition still refuses.
func TestServe_MigrateOnlyNeedsNoEventsToken(t *testing.T) {
	cfg, dir := siteConfig(t, withForwarder)
	db := staleDatabase(t, dir)
	var b bytes.Buffer
	if code := serve([]string{"--config", cfg}, &b, &serveHooks{signals: make(chan os.Signal, 1)}); code == exitOK || !strings.Contains(b.String(), "events.token_file") {
		t.Fatalf("a normal serve with no events token = %d: %s", code, b.String())
	}
	if steps, _ := store.PendingMigrations(db); len(steps) == 0 {
		t.Fatal("the refused serve migrated the database")
	}
	backup := filepath.Join(t.TempDir(), "controller.db.bak")
	b.Reset()
	if code := serve([]string{"--config", cfg, "--migrate-only", "--migrate-backup", backup}, &b, &serveHooks{signals: make(chan os.Signal, 1)}); code != exitOK {
		t.Fatalf("serve --migrate-only = %d: %s", code, b.String())
	}
	if steps, _ := store.PendingMigrations(db); len(steps) != 0 {
		t.Fatalf("still pending: %v", steps)
	}
	if _, err := os.Stat(backup); err != nil {
		t.Fatalf("no backup: %v", err)
	}
}

// --migrate-only keeps the mandatory backup: without one it exits 3 and changes nothing.
func TestServe_MigrateOnlyStillNeedsABackup(t *testing.T) {
	cfg, dir := siteConfig(t, withForwarder)
	db := staleDatabase(t, dir)
	var b bytes.Buffer
	if code := serve([]string{"--config", cfg, "--migrate-only"}, &b, &serveHooks{signals: make(chan os.Signal, 1)}); code != exitBackupRequired {
		t.Fatalf("serve --migrate-only without a backup = %d: %s", code, b.String())
	}
	if steps, _ := store.PendingMigrations(db); len(steps) == 0 {
		t.Fatal("the refused run migrated the database")
	}
}

// fileBytes reads the database file's bytes.
func fileBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// db-status answers current (0), needs a migration (3, steps on stdout) and cannot tell (1), with
// no events token on the host and while another process holds the instance lock, and leaves the
// database's bytes as they were.
func TestDBStatus_AnswersEachCase(t *testing.T) {
	t.Run("a missing database is current", func(t *testing.T) {
		cfg, _ := siteConfig(t, withForwarder)
		code, out, errs := runCmd(t, "db-status", "--config", cfg)
		if code != exitOK || !strings.Contains(out, "current") {
			t.Fatalf("db-status = %d\n%s%s", code, out, errs)
		}
	})
	t.Run("a current database", func(t *testing.T) {
		cfg, dir := siteConfig(t, withForwarder)
		db := filepath.Join(dir, "state", "controller.db")
		st, err := store.Open(db)
		if err != nil {
			t.Fatal(err)
		}
		// the store stays open: it holds the instance lock, as a running controller does
		defer st.Close()
		before := fileBytes(t, db)
		code, out, errs := runCmd(t, "db-status", "--config", cfg)
		if code != exitOK || !strings.Contains(out, "current") {
			t.Fatalf("db-status = %d\n%s%s", code, out, errs)
		}
		if !bytes.Equal(before, fileBytes(t, db)) {
			t.Fatal("db-status changed the database file")
		}
	})
	t.Run("a pending migration, while the lock is held", func(t *testing.T) {
		cfg, dir := siteConfig(t, withForwarder)
		db := staleDatabase(t, dir)
		lock, err := store.LockInstance(db)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Release()
		before := fileBytes(t, db)
		code, out, errs := runCmd(t, "db-status", "--config", cfg)
		if code != exitBackupRequired || !strings.Contains(out, "create index") {
			t.Fatalf("db-status = %d\n%s%s", code, out, errs)
		}
		if !bytes.Equal(before, fileBytes(t, db)) {
			t.Fatal("db-status changed the database file")
		}
		if steps, _ := store.PendingMigrations(db); len(steps) == 0 {
			t.Fatal("db-status migrated the database")
		}
	})
	t.Run("a file that is not a store database cannot be judged", func(t *testing.T) {
		cfg, dir := siteConfig(t, nil)
		db := filepath.Join(dir, "state", "controller.db")
		writeFile(t, db, "this is not a database, and it is long enough to look like a header-less file\n", 0o600)
		before := fileBytes(t, db)
		code, out, errs := runCmd(t, "db-status", "--config", cfg)
		if code != exitProblem || strings.Contains(out, "current") || !strings.Contains(errs, "cannot tell") {
			t.Fatalf("db-status = %d\n%s%s", code, out, errs)
		}
		if !bytes.Equal(before, fileBytes(t, db)) {
			t.Fatal("db-status changed the file")
		}
	})
	t.Run("--db names the database without a configuration", func(t *testing.T) {
		_, dir := siteConfig(t, nil)
		db := staleDatabase(t, dir)
		code, out, errs := runCmd(t, "db-status", "--db", db)
		if code != exitBackupRequired || !strings.Contains(out, "create index") {
			t.Fatalf("db-status = %d\n%s%s", code, out, errs)
		}
		if code, _, _ := runCmd(t, "db-status", "--db", db, "--config", "x"); code != exitUsage {
			t.Fatalf("both flags = %d", code)
		}
		if code, _, _ := runCmd(t, "db-status"); code != exitUsage {
			t.Fatalf("no flag = %d", code)
		}
	})
	t.Run("an unreadable configuration is a usage error", func(t *testing.T) {
		code, out, _ := runCmd(t, "db-status", "--config", filepath.Join(t.TempDir(), "missing.yaml"))
		if code != exitUsage || strings.Contains(out, "current") {
			t.Fatalf("db-status = %d: %s", code, out)
		}
	})
	t.Run("a schema newer than this binary cannot be judged", func(t *testing.T) {
		cfg, dir := siteConfig(t, nil)
		db := filepath.Join(dir, "state", "controller.db")
		st, err := store.Open(db)
		if err != nil {
			t.Fatal(err)
		}
		st.Close()
		removeJobsColumn(t, db)
		code, out, errs := runCmd(t, "db-status", "--config", cfg)
		if code != exitProblem || strings.Contains(out, "current") {
			t.Fatalf("db-status = %d\n%s%s", code, out, errs)
		}
	})
}

// removeJobsColumn drops a base column of the jobs table: a database no migration can bring current.
func removeJobsColumn(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DROP INDEX IF EXISTS idx_jobs_state`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE jobs DROP COLUMN agent_key`); err != nil {
		t.Fatal(err)
	}
}
