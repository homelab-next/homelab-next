// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// dbStatus is `controller db-status (--config FILE | --db PATH)`: it answers, before this binary is run on the
// database, whether this binary can open the database as it is or needs a migration first. It is
// read-only (store.MigrationStatus: the file opened mode=ro, no lock; nothing is created beside a cleanly stopped
// controller's database), so it
// answers while another controller is running and holding the instance lock, and it needs only
// the database's path (named by --db, or by the db_path of --config, which is the only part of the
// configuration it reads), not the events token or any other serving-only file. --db lets a
// deployment ask before it has rendered the new release's configuration. Exit statuses, which a caller can rely on:
//
//	0  current: this binary opens the database as it is (a database that does not exist yet counts: serve creates it)
//	3  needs a migration: the steps are on stdout, one per line; serve refuses with the same status until
//	   it is given --migrate-backup, and serve --migrate-only --migrate-backup PATH migrates it
//	1  cannot tell: the configuration or the database could not be read or judged (not a store database,
//	   a schema this binary cannot migrate, a permission error); the reason is on stderr
//	2  a usage error or an unreadable configuration
//
// Anything but 0 must never be read as "current".
func dbStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("controller db-status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "the controller's configuration: its db_path names the database")
	dbFlag := fs.String("db", "", "the database's path, instead of --config")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 || (*cfgPath == "") == (*dbFlag == "") {
		fmt.Fprintln(stderr, "controller db-status: exactly one of --config and --db is required, and nothing else")
		return exitUsage
	}
	dbPath := *dbFlag
	if *cfgPath != "" {
		cfg, dir, err := loadStoreConfig(*cfgPath)
		if err != nil {
			fmt.Fprintln(stderr, "controller db-status:", oneLine(err.Error()))
			if isUnreadable(err) {
				return exitUsage
			}
			return exitProblem
		}
		if cfg.DBPath == "" {
			fmt.Fprintln(stderr, "controller db-status: db_path is required")
			return exitProblem
		}
		dbPath = resolveIn(dir, cfg.DBPath)
	}
	steps, err := store.MigrationStatus(dbPath)
	if err != nil {
		fmt.Fprintln(stderr, "controller db-status: cannot tell:", oneLine(err.Error()))
		return exitProblem
	}
	if len(steps) == 0 {
		fmt.Fprintln(stdout, "current")
		return exitOK
	}
	fmt.Fprintln(stdout, strings.Join(steps, "\n"))
	return exitBackupRequired
}
