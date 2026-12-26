#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# `make precheck`: every static gate in one parallel run, so a change fails in a minute or two on a
# workstation (and in CI's first job) instead of ten minutes into the test matrix. It runs the
# Makefile's precheck-run target (the static gates of `make check`, hygiene, the invariants' fast
# criteria, the ratchets against BASE and the `static` pytest rules) with `make -k -j`, each
# target's output kept together, and prints the failed targets and the time taken at the end.
#
#   tools/precheck.sh            run it (what `make precheck` does)
#
# Environment:
#   PY              the interpreter (default python3)
#   PRECHECK_JOBS   make's job count (default: the CPU count, or this run's share of it)
#   PRECHECK_SLOTS  how many runs this machine takes at a time (default: one per 16 CPUs, at least
#                   one; 0: do not wait). The others wait in the kernel's queue; CI never waits. With
#                   more than one, each run takes its share, the CPU count divided by the slots (at
#                   least 1), as make's job count and as PYTEST_XDIST_AUTO_NUM_WORKERS (what
#                   `pytest -n auto` starts): runs that each use every CPU push gates over their time
#                   limits. Not in CI, not when PRECHECK_JOBS is given; a
#                   PYTEST_XDIST_AUTO_NUM_WORKERS the caller set is kept.
#   PRECHECK_SMALL_MACHINE  1: run on a machine with less than 12 GB of memory. Without it such a
#                   machine refuses, before anything starts: when memory runs out the kernel ends
#                   whatever it likes, other programs included. Not in CI, whose runners do nothing
#                   else; a system that does not say its memory (no /proc/meminfo) is not judged
#   PRECHECK_SLOT_DIR  where the lock files are (default: ~/.cache/homelab-next/precheck)
#   PRECHECK_PART   all (default: everything), or gates: everything but static-tests and invariants,
#                   which CI runs as jobs of their own (precheck-parts)
#   BASE            the commit the ratchets compare with; when unset, CI's event base
#                   (HNX_PR_BASE / HNX_PUSH_BEFORE through homelabnext.gitbase) in CI, otherwise
#                   the merge base with origin/main; with neither, the ratchets are skipped (said so)
#
# hnx-script:
#   id: precheck
#   kind: tool
#   purpose: Run every static gate (lint, schemas, docs facts, catalogs, ratchets, leak and hygiene scans, invariants' fast criteria, the static pytest rules) in one parallel make run and name what failed.
#   owner: maintainers
#   trigger: [make:precheck]
#   inputs: PY, PRECHECK_JOBS, PRECHECK_SLOTS, PRECHECK_SMALL_MACHINE, PRECHECK_SLOT_DIR, PRECHECK_PART, PYTEST_XDIST_AUTO_NUM_WORKERS, BASE, HNX_PR_BASE, HNX_PUSH_BEFORE; the working tree
#   outputs: each gate's output, grouped per make target; the failed targets and the elapsed time
#   exit:
#     "0": every gate passed
#     "1": some gate failed (the targets are named)
#     "2": the base could not be decided in CI, or PRECHECK_PART names no part
#     "3": this machine has too little memory for the checks (PRECHECK_SMALL_MACHINE=1 runs them all the same); nothing was run
set -uo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo" || exit 2
PY=${PY:-python3}
# the memory the machine has, in GB, rounded; nothing where the system does not say
memory=$(awk '$1 == "MemTotal:" && $2 > 0 {printf "%d", $2 / 1048576 + 0.5}' "${PRECHECK_MEMINFO:-/proc/meminfo}" 2>/dev/null)
if [ -z "${CI:-}" ] && [ "${PRECHECK_SMALL_MACHINE:-}" != 1 ] && [ -n "$memory" ] && [ "$memory" -lt 12 ]; then
  echo "precheck: this machine has $memory GB of memory and the checks start only from 12 GB on: when memory runs out the kernel ends other programs here too. Run them on a bigger machine; PRECHECK_SMALL_MACHINE=1 runs them here on purpose" >&2
  exit 3
fi
# The invariants' observables call bare `python3`: it has to be the interpreter the gates run with (a
# push hook passes a venv's PY from a shell where that venv is not active), so put its directory
# first on PATH. Only when `python3` is not already that one: a system directory moved to the front
# would shadow the caller's own tools.
pydir=$(dirname "$(command -v "$PY")")
pydir=$(cd "$pydir" 2>/dev/null && pwd) || pydir=
if [ -n "$pydir" ] && [ -x "$pydir/python3" ] && [ "$(command -v python3)" != "$pydir/python3" ]; then
  export PATH="$pydir:$PATH"
fi
cpus=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)
slots=${PRECHECK_SLOTS:-$((cpus < 32 ? 1 : cpus / 16))}
[[ "$slots" =~ ^[0-9]+$ ]] || { echo "precheck: PRECHECK_SLOTS is not a number" >&2; exit 2; }
jobs=${PRECHECK_JOBS:-$cpus}
# a run that shares the machine takes its share; a nested run keeps what it was given
if [ -z "${CI:-}${HNX_PR_BASE:-}${HNX_PUSH_BEFORE:-}${PRECHECK_SLOT_HELD:-}${PRECHECK_JOBS:-}" ] &&
  [ "$slots" -gt 1 ]; then
  jobs=$((cpus < slots ? 1 : cpus / slots))
  export PYTEST_XDIST_AUTO_NUM_WORKERS="${PYTEST_XDIST_AUTO_NUM_WORKERS:-$jobs}"
fi

# CI's jobs together run all of precheck-run (tests/gates/test_precheck_parts.py)
case "${PRECHECK_PART:-all}" in
  all) goal=(precheck-run) ;;
  gates) goal=(-o static-tests -o invariants precheck-run) ;;
  *) echo "precheck: no part named $PRECHECK_PART" >&2; exit 2 ;;
esac

base=${BASE:-}
if [ -z "$base" ]; then
  if [ -n "${HNX_PR_BASE:-}${HNX_PUSH_BEFORE:-}" ]; then
    # CI: the one base rule (homelabnext/gitbase.py); a root commit has none
    base=$("$PY" -m homelabnext.gitbase --allow-root) || { echo "precheck: no base"; exit 2; }
  elif git rev-parse -q --verify origin/main >/dev/null; then
    base=$(git merge-base origin/main HEAD 2>/dev/null || true)
  fi
fi
if [ -n "$base" ]; then
  echo "precheck: base $base, $jobs jobs"
else
  echo "precheck: no base (no origin/main): the ratchets are skipped; $jobs jobs"
fi

# PRECHECK_SLOT_HELD: a run started by a gate of this run (the tests of this file) never waits for it
slot_dir=${PRECHECK_SLOT_DIR:-${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/homelab-next/precheck}
if [ -z "${CI:-}${PRECHECK_SLOT_HELD:-}" ] && [ "$slots" -gt 0 ] && command -v flock >/dev/null &&
  mkdir -p "$slot_dir" 2>/dev/null && [ -w "$slot_dir" ]; then
  i=1
  how=(-n)
  while :; do
    exec 9>"$slot_dir/$i.lock"
    flock "${how[@]}" 9 && break
    i=$((i + 1))
    [ "$i" -le "$slots" ] && continue
    i=1
    [ "${how[0]}" = -w ] || echo "precheck: this machine is busy with $slots other run(s); waiting for a turn (PRECHECK_SLOTS=0 does not wait)"
    how=(-w 5)
  done
  export PRECHECK_SLOT_HELD=1
fi

log=$(mktemp)
trap 'rm -f "$log"' EXIT
start=$(date +%s)
make -k -j"$jobs" --output-sync=target --no-print-directory "${goal[@]}" PY="$PY" \
  ${base:+BASE="$base"} 2>&1 9>&- | tee "$log"
rc=${PIPESTATUS[0]}
took=$(($(date +%s) - start))

if [ "$rc" -eq 0 ]; then
  echo "precheck: OK in ${took}s"
  exit 0
fi
failed=$(sed -nE 's/^make(\[[0-9]+\])?: \*\*\* \[[^]]*: ([A-Za-z0-9_.-]+)\] Error .*/\2/p' "$log" | grep -vx precheck-run | sort -u | tr '\n' ' ')
echo "precheck: FAILED in ${took}s: ${failed:-see the output above}"
exit 1
