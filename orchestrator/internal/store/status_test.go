// SPDX-License-Identifier: Apache-2.0

package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// A controller that stopped cleanly leaves a WAL database with no -wal and no -shm; asking about it
// must leave it so (a -shm made by whoever asks could be one the service cannot open).
func TestMigrationStatus_LeavesNoFilesBesideACleanlyClosedDatabase(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "controller.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	before := dirNames(t, dir)
	for _, n := range before {
		if strings.HasSuffix(n, "-wal") || strings.HasSuffix(n, "-shm") {
			t.Fatalf("a closed store left %v", before)
		}
	}
	steps, err := MigrationStatus(path)
	if err != nil || len(steps) != 0 {
		t.Fatalf("MigrationStatus = %v, %v", steps, err)
	}
	if after := dirNames(t, dir); strings.Join(after, " ") != strings.Join(before, " ") {
		t.Fatalf("MigrationStatus created files: %v, was %v", after, before)
	}
}

// While a controller has the database open, what it has committed to the -wal and not yet
// checkpointed is part of the database: the answer must include it.
func TestMigrationStatus_ReadsTheWALOfARunningController(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controller.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	running, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=wal_autocheckpoint(0)")
	if err != nil {
		t.Fatal(err)
	}
	defer running.Close()
	running.SetMaxOpenConns(1)
	if _, err := running.Exec(`DROP INDEX idx_jobs_submitter_created_jd`); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path + "-wal"); err != nil || fi.Size() == 0 {
		t.Fatalf("the change is not in the -wal: %v", err)
	}
	steps, err := MigrationStatus(path)
	if err != nil || len(steps) == 0 {
		t.Fatalf("MigrationStatus missed the change in the -wal: %v, %v", steps, err)
	}
}

func TestMigrationStatus_ErrorsNameTheDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controller.db")
	if err := os.WriteFile(path, []byte("this is not a database, and it is long enough to look like a header-less file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := MigrationStatus(path)
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("MigrationStatus = %v", err)
	}
}
