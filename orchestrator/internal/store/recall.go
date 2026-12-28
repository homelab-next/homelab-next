// SPDX-License-Identifier: Apache-2.0

package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// The table of the runs that belong to an incident recall (ADR-0047 decision 12). It is made
// only when a configuration names a recall source, so no other database gets it.
const recallTableDDL = `CREATE TABLE IF NOT EXISTS recall_runs (run_id TEXT PRIMARY KEY, recall TEXT NOT NULL)`

// EnableRecall makes the table and has every job read carry its Recall.
func (s *Store) EnableRecall() error {
	if _, err := s.db.Exec(recallTableDDL); err != nil {
		return fmt.Errorf("create table recall_runs: %w", err)
	}
	s.recall.Store(true)
	return nil
}

// SetRunRecall records that runID is a run of the recall name.
func (s *Store) SetRunRecall(runID, name string) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO recall_runs (run_id, recall) VALUES (?, ?)`, runID, name)
	return err
}

type rowQueryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

// fillRecall sets each job's Recall; nothing before EnableRecall.
func (s *Store) fillRecall(q rowQueryer, jobs ...*Job) error {
	if !s.recall.Load() {
		return nil
	}
	for _, j := range jobs {
		err := q.QueryRow(`SELECT recall FROM recall_runs WHERE run_id = ?`, j.RunID).Scan(&j.Recall)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read the recall of %s: %w", j.RunID, err)
		}
	}
	return nil
}
