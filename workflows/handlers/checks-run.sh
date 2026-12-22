#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: workflow-broker-checks-run
#   kind: tool
#   purpose: Broker handler for checks.run and checks.probe; runs one allowlisted read-only check of the site's bin/checks and prints its JSON.
#   owner: broker
#   trigger: [manual]
#   inputs: the validated params as JSON on stdin (check, args); HNX_BROKER_ACTION; the site's allowlist file
#   outputs: one JSON document on stdout (check, status, exit, result, stderr, truncated)
#   exit:
#     "0": the check was judged and, when allowed, run; the status field says ok, problem, not-measured, usage-error, error (also when there is no interpreter or package) or refused
#     "1": the handler cannot work (no allowlist, an action it does not serve)
#
# The workflow broker's handler for checks.run and checks.probe (workflows/broker.manifest.json).  All
# of the logic is in homelabnext.checks_run: the typed arguments, the allowlist, the argument list the
# script gets (never a shell), the exit-code mapping and the output cap.
#
# The broker hands a handler PATH, LANG, HOME, TMPDIR and HNX_BROKER_* only, and the system python3 need
# not have homelabnext.  So the interpreter is the one the installed runtime's own command starts with
# (the role's broker_hnx_bin); HNX_TRIAGE_PYTHON overrides it where a caller can set it.
set -eu

cannot() {
    # a document on stdout and exit 0, so the caller reads the reason instead of a bare handler-failed
    echo "checks handler: $1" >&2
    printf '{"check": null, "status": "error", "exit": null, "result": null, "stderr": "checks handler: %s", "stderr_truncated": false, "truncated": false}\n' "$1"
    exit 0
}

runtime=/opt/hnx/bin/hnx
py=${HNX_TRIAGE_PYTHON:-}
[ -n "$py" ] || py=$(sed -n '1s/^#![[:space:]]*//p' "$runtime" 2>/dev/null) || py=
[ -n "$py" ] && [ -x "$py" ] || cannot "no interpreter: $runtime names none that can be run"
"$py" -c 'import homelabnext.checks_run' >/dev/null 2>&1 || cannot "the package homelabnext.checks_run cannot be imported by $py"
exec "$py" -m homelabnext.checks_run
