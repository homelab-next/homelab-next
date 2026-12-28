// SPDX-License-Identifier: Apache-2.0

// Command controller is the orchestration controller (ADR-0026): it queues agent jobs, admits them
// to the backend pool and runs each on the configured runner, behind the job API. See
// docs/orchestration-controller.md.
//
//	controller serve   --config FILE [--migrate-backup PATH]
//	controller serve   --config FILE --migrate-only --migrate-backup PATH
//	controller db-status (--config FILE | --db PATH)
//	controller check   --config FILE [--production]
//	controller token-keys
//	controller migrate --config FILE [--site-renames FILE] [--profile-aliases FILE] [--scope FILE]
//	                   [--engine-metrics FILE] [--allow-unauthenticated-api] --out FILE
//	controller agent-units --config FILE --out DIR [--check]
//	controller report  --config FILE --pending
//
// Exit statuses: 0 success; 1 a problem with the configuration, its files or the service; 2 a usage
// error or an unreadable file; 3 (serve) the database needs a migration and no --migrate-backup
// was given, which the service unit lists in RestartPreventExitStatus= so it does not crash-loop;
// 3 (db-status) the database needs a migration (0 current, 1 cannot tell, never read as current).
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/homelab-next/homelab-next/orchestrator/internal/api"
	agentrunner "github.com/homelab-next/homelab-next/orchestrator/internal/runner/agent"
)

// Exit statuses.
const (
	exitOK             = 0
	exitProblem        = 1
	exitUsage          = 2
	exitBackupRequired = 3
	exitServing        = 4 // `report`: a controller is running and does it itself
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usageText = `usage:
  controller serve   --config FILE [--migrate-backup PATH]
  controller db-status (--config FILE | --db PATH)
  controller check   --config FILE [--production]
  controller token-keys
  controller migrate --config FILE --out FILE [--site-renames FILE] [--profile-aliases FILE]
                     [--scope FILE] [--engine-metrics FILE] [--allow-unauthenticated-api]
  controller agent-units --config FILE --out DIR [--check]
  controller report  --config FILE --pending
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return exitUsage
	}
	switch args[0] {
	case "serve":
		return serve(args[1:], stderr, nil)
	case "check":
		return check(args[1:], stdout, stderr)
	case "token-keys":
		// the optional keys of a tokens file entry this binary reads: the deploy asks before it
		// writes them (a binary from before them answers "unknown command")
		if len(args) != 1 {
			fmt.Fprint(stderr, usageText)
			return exitUsage
		}
		fmt.Fprintln(stdout, strings.Join(api.OptionalTokenKeys(), "\n"))
		return exitOK
	case "db-status":
		return dbStatus(args[1:], stdout, stderr)
	case "migrate":
		return migrate(args[1:], stdout, stderr)
	case "report":
		return report(args[1:], stdout, stderr)
	case "agent-units":
		return agentUnits(args[1:], stdout, stderr)
	case agentrunner.SupervisorCommand:
		// one agent session's supervisor, started by the development launcher as /proc/self/exe
		// (package runner/agent); not a command an operator runs
		return agentrunner.Supervise(args[1:])
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usageText)
		return exitOK
	}
	fmt.Fprintf(stderr, "controller: unknown command %q\n%s", args[0], usageText)
	return exitUsage
}
