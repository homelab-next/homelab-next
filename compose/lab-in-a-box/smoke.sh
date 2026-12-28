#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Lab-in-a-box smoke test: bring the stack up, wait until every service reports healthy, check
# each service directly (the broker end to end included), run `hnx conform` where it exists,
# write a report, tear down.
#
#   compose/lab-in-a-box/smoke.sh [--keep] [--no-build] [--require-conformance] [--report-dir DIR]
#                                 [--cold-start | --power-cut] [--service-drill] [--server-secrets]
#
# --cold-start and --power-cut (cold_start.py, ADR-0042 decision 8) change how the stack comes up:
# tier by tier in the order of the recovery graph, then a clean stop (--cold-start) or a kill
# (--power-cut), the same tiered start again, and a row written before must read back.  The checks
# after that are the same.  A tier may take LAB_COLD_WAIT_S seconds (default 420).
#
# --service-drill (drill_service.py, ADR-0042 decision 3), after the other checks: the catalog's
# database is dumped, restored into a throw-away instance of its own and checked there.
#
# --server-secrets (server-secrets.yml, ADR-0042 decision 6; off by default): the secret store runs
# in server mode, sealed after every start, and server_secrets.py unseals it with throw-away shares
# that are never written.  With --cold-start or --power-cut the restart has to unseal it again.
#
# Exit codes: 0 all good; 1 a service or check failed; 2 usage; 3 docker or compose missing, or the
# bind guard could not resolve the compose configuration (nothing was run); 4 refused a
# non-loopback LAB_BIND or published port (see bind_guard.sh; nothing was run); 5 a published
# port is already bound on this host (nothing was started).
# The conformance step degrades gracefully: with no `hnx conform` it is reported as "skipped"
# and does not fail the run, unless --require-conformance is given: then every expected
# capability (HNX_CONFORM_CAPS) must have run (against a fake or the real container) and passed,
# or the run exits 1 and report.json says which capability did not run and why
# (conformance.missing).  The nightly and CI gates give the flag (LL-548).  Settings: .env.example, overridden by .env, overridden by the
# environment (the order docker compose itself uses).
# hnx-script:
#   id: lab-smoke
#   kind: tool
#   purpose: Bring the lab-in-a-box up, check every service, run conformance where present, tear down.
#   owner: lab-in-a-box
#   trigger: [ci:nightly/lab-in-a-box, ci:nightly/lab-cold-start, ci:nightly/lab-service-drill, ci:ci/lab-in-a-box, make:lab-smoke]
#   inputs: compose/lab-in-a-box settings (.env.example, .env, environment); --cold-start or --power-cut, --service-drill
#   outputs: build/lab-smoke/report.json (or --report-dir)
#   exit:
#     "0": all good
#     "1": a service or check failed
#     "2": usage
#     "3": docker or compose missing, or the compose configuration could not be resolved
#     "4": refused a non-loopback LAB_BIND or published port
#     "5": a published port is already bound on this host
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
keep=0
build=1
mode=""
service_drill=0
require_conformance=0
server_secrets=0
report_dir="$repo/build/lab-smoke"
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) keep=1 ;;
    --no-build) build=0 ;;
    --require-conformance) require_conformance=1 ;;
    --cold-start|--power-cut)
      [ -z "$mode" ] || { echo "smoke.sh: give one of --cold-start and --power-cut" >&2; exit 2; }
      mode="${1#--}" ;;
    --service-drill) service_drill=1 ;;
    --server-secrets) server_secrets=1 ;;
    --report-dir) shift; report_dir="${1:?--report-dir needs a path}" ;;
    -h|--help) sed -n '2,28p' "$0"; exit 0 ;;
    *) echo "smoke.sh: unknown option $1" >&2; exit 2 ;;
  esac
  shift
done

# before anything else: never publish the unauthenticated stack beyond loopback by accident
LAB_GUARD_DIR="$here"
# shellcheck source=bind_guard.sh
. "$here/bind_guard.sh"
lab_bind_guard
guard_status=$?
[ "$guard_status" -eq 0 ] || exit "$guard_status"  # 3 cannot resolve, 4 refused

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "smoke.sh: docker with the compose plugin is required; nothing was run" >&2
  exit 3
fi

# never start while something else holds a published port: it would answer the checks (LL-550)
lab_port_preflight || exit $?

mkdir -p "$report_dir"
rm -f "$report_dir/cold-start.json" "$report_dir/checks.json" "$report_dir/drills.json"
env_args=(--env-file "$here/.env.example")
[ -f "$here/.env" ] && env_args+=(--env-file "$here/.env")
compose_files=(-f "$here/docker-compose.yml")
[ "$server_secrets" -eq 0 ] || compose_files+=(-f "$here/server-secrets.yml")
dc() { docker compose "${env_args[@]}" "${compose_files[@]}" "$@"; }

# the environment wins over both files, as it does for docker compose (and for the bind guard);
# the values are the guard's own reading of the files, never the files run as bash
lab_export_effective_env

status=0
conform_caps="${HNX_CONFORM_CAPS:-lake-query lake-catalog object-store events secrets notify inference cases}"
conform_state="skipped"
conform_note=""
# one "<capability> <real|fake> <pass|fail|no-suite>" line per conformance run (report.json)
conform_caps_file="$report_dir/conform-caps.txt"
: >"$conform_caps_file"

# conform_missing_suite RC LOG CAP: true only when `hnx conform run CAP` failed because no suite
# ships for CAP: exit 2 with the CLI's own message for that case, at the start of a line.  Any
# other non-zero exit (1 a check failed, 2 a misconfigured adapter, 100 could not measure) is a
# failure, whatever product text ("HTTP Error 404: Not Found") a failing check's evidence holds.
conform_missing_suite() {
  [ "$1" -eq 2 ] || return 1
  grep -qE "^hnx conform: (suite for '$3' not found|unknown capability '$3')" "$2"
}

# conform_failure_summary LOG: what a failed `hnx conform run` said, for the job log (the full
# log is only in the report directory): its verdict line and every failed, untested or erroring
# check with its evidence, at most 20 lines of at most 300 characters; for output not in that
# shape (a crash), its last 5 lines.  The value of every set variable whose name says it holds a
# credential (SECRET, PASSWORD, TOKEN, _KEY) is masked, should an adapter ever echo one.
conform_failure_summary() {
  local out line name val
  out="$(grep -E '^(FAIL|PASS|COULD NOT MEASURE|MISCONFIGURED)  |^  (\[(FAIL|UNTESTED)\] |ERROR |FAIL )' "$1" | head -n 20)"
  [ -n "$out" ] || out="$(tail -n 5 "$1")"
  while IFS= read -r line; do
    for name in $(compgen -v); do
      case "$name" in *SECRET*|*PASSWORD*|*TOKEN*|*_KEY) ;; *) continue ;; esac
      val="${!name-}"
      [ "${#val}" -ge 4 ] && line="${line//"$val"/***}"
    done
    printf 'smoke.sh:   %s\n' "${line:0:300}"
  done <<<"$out"
}

# uptime_hint: after `up --wait` failed, one line when the uptime service is there but not
# running healthy.  Its 2.x image is rootless (uid 1000); a volume kept from a 1.x lab (--keep,
# make lab-up) is root-owned, so the server cannot write it and never turns healthy.
uptime_hint() {
  local state
  state="$(dc ps -a --format '{{.State}} {{.Health}}' uptime 2>/dev/null | head -n 1)"
  case "$state" in
    ""|"running healthy") ;;
    *) echo "smoke.sh: hint: uptime is not healthy ($state); if its uptime-data volume was kept from a 1.x lab it is root-owned and the rootless 2.x image cannot write it: make lab-down (docker compose down -v), then retry" >&2 ;;
  esac
}
collect_logs() {
  dc ps -a >"$report_dir/ps.txt" 2>&1
  dc logs --no-color --tail 200 >"$report_dir/compose.log" 2>&1
}

teardown() {
  if [ "$keep" -eq 1 ]; then
    echo "smoke.sh: --keep given, leaving the stack up (make lab-down to remove it)"
  else
    dc down --volumes --remove-orphans >/dev/null 2>&1
  fi
}

# conform_required_check: with --require-conformance, one "<capability> <reason>" line in
# conform-missing.txt for every expected capability that did not run (and passed or failed on its
# own); a failed run of one is already a failure and is not listed here
conform_required_check() {
  local cap row result reason
  : >"$report_dir/conform-missing.txt"
  [ "$require_conformance" -eq 1 ] || return 0
  for cap in $conform_caps; do
    row="$(grep -E "^$cap " "$conform_caps_file" | tail -n 1)"
    result="${row##* }"
    reason=""
    if [ -z "$row" ]; then
      if [ "$conform_state" = "skipped" ]; then
        reason="hnx conform did not run (not available in this environment, or the stack failed before conformance)"
      else
        reason="no conformance run was recorded for it"
      fi
    elif [ "$result" = "no-suite" ]; then
      reason="no conformance suite is shipped for it"
    fi
    [ -z "$reason" ] || echo "$cap $reason" >>"$report_dir/conform-missing.txt"
  done
  if [ -s "$report_dir/conform-missing.txt" ]; then
    echo "smoke.sh: --require-conformance: these capabilities did not run conformance:" >&2
    sed 's/^/smoke.sh:   /' "$report_dir/conform-missing.txt" >&2
    status=1
  fi
}

write_report() {
  python3 - "$report_dir" "$status" "$conform_state" "$conform_note" "$require_conformance" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
checks = d / "checks.json"
doc = json.loads(checks.read_text()) if checks.exists() else {"checks": [], "ok": False}
caps_file = d / "conform-caps.txt"
rows = caps_file.read_text().split("\n") if caps_file.exists() else []
# which capabilities ran against a real container and which only against the built-in fake
caps = {r.split()[0]: {"subject": r.split()[1], "result": r.split()[2]} for r in rows if r.strip()}
# --require-conformance: every capability that did not run, with the reason (conform-missing.txt)
missing_file = d / "conform-missing.txt"
missing = {}
for r in missing_file.read_text().split("\n") if missing_file.exists() else []:
    if r.strip():
        cap, _, why = r.partition(" ")
        missing[cap] = why
report = {
    "ok": sys.argv[2] == "0",
    "checks": doc["checks"],
    "conformance": {
        "state": sys.argv[3],
        "note": sys.argv[4],
        "required": sys.argv[5] == "1",
        "missing": missing,
        "capabilities": caps,
    },
}
cold = d / "cold-start.json"
if cold.exists():
    report["cold_start"] = json.loads(cold.read_text())
drills = d / "drills.json"
if drills.exists():
    report["service_drill"] = json.loads(drills.read_text())["services"]
(d / "report.json").write_text(json.dumps(report, indent=2) + "\n")
print(f"smoke.sh: report written to {d / 'report.json'}")
PY
}

finish() {
  collect_logs
  teardown
  conform_required_check
  write_report
  exit "$status"
}
trap finish EXIT

if [ -n "$mode" ]; then
  cold_args=(--mode "$mode" --report-dir "$report_dir" --wait "${LAB_COLD_WAIT_S:-420}")
  [ "$build" -eq 1 ] || cold_args+=(--no-build)
  [ "$server_secrets" -eq 0 ] || cold_args+=(--server-secrets)
  if ! python3 "$here/cold_start.py" "${cold_args[@]}" -- \
    docker compose "${env_args[@]}" "${compose_files[@]}"; then
    uptime_hint
    status=1
    exit "$status"
  fi
else
  up_args=(up -d --wait --wait-timeout 420)
  [ "$build" -eq 1 ] && up_args+=(--build)
  echo "smoke.sh: bringing the stack up"
  if ! dc "${up_args[@]}"; then
    echo "smoke.sh: the stack did not become healthy" >&2
    uptime_hint
    status=1
    exit "$status"
  fi
  if [ "$server_secrets" -eq 1 ] && ! python3 "$here/server_secrets.py"; then
    status=1
    exit "$status"
  fi
fi

echo "smoke.sh: every service reports healthy; checking each one directly"
# the broker end-to-end scenario runs inside the broker-edge container (smoke_checks.py: broker)
LAB_BROKER_E2E="$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' \
  docker compose "${env_args[@]}" -f "$here/docker-compose.yml" exec -T broker-edge \
  python /src/compose/lab-in-a-box/broker_e2e.py run --json)"
export LAB_BROKER_E2E
# the controller serves on loopback inside its container (the agent runner's development launcher
# refuses any other bind), so the orchestration check's requests run there (smoke_checks.py)
LAB_ORCHESTRATION_EXEC="$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' \
  docker compose "${env_args[@]}" -f "$here/docker-compose.yml" exec -T orchestrator)"
export LAB_ORCHESTRATION_EXEC
python3 "$here/smoke_checks.py" --report "$report_dir/checks.json" || status=1

# --- conformance: only where the harness exists ---------------------------------------------
endpoints="$report_dir/endpoints.env"
{
  echo "HNX_ENDPOINT_LAKE_QUERY=http://${LAB_BIND}:${LAB_PORT_QUERY}"
  echo "HNX_ENDPOINT_LAKE_CATALOG=http://${LAB_BIND}:${LAB_PORT_CATALOG}"
  echo "HNX_ENDPOINT_OBJECT_STORE=http://${LAB_BIND}:${LAB_PORT_OBJECT_STORE}"
  echo "HNX_ENDPOINT_EVENTS=nats://${LAB_BIND}:${LAB_PORT_EVENTS}"
  echo "HNX_ENDPOINT_SECRETS=http://${LAB_BIND}:${LAB_PORT_SECRETS}"
  echo "HNX_ENDPOINT_NOTIFY=http://${LAB_BIND}:${LAB_PORT_NOTIFY}"
  echo "HNX_ENDPOINT_INFERENCE=http://${LAB_BIND}:${LAB_PORT_INFERENCE}"
  echo "HNX_ENDPOINT_CASES=http://${LAB_BIND}:${LAB_PORT_CASES}"
  # the optional gateway profile (not started here; targets/inference-gateway.yml reads it)
  echo "HNX_ENDPOINT_LLM_GATEWAY=http://${LAB_BIND}:${LAB_PORT_GATEWAY}"
} >"$endpoints"

conform_cmd="${HNX_CONFORM_CMD:-hnx conform run}"
if ${conform_cmd%% run*} --help >/dev/null 2>&1; then
  conform_state="pass"
  set -a; . "$endpoints"; set +a
  # the events target's user (targets/events.yml); exported, never written to the report
  export HNX_SECRET_EVENTS_CONFORMANCE="${LAB_EVENTS_CONFORMANCE_PASSWORD:-}"
  for cap in $conform_caps; do
    # a real-product adapter for this capability, when one ships, replaces the built-in fake
    target_args=""
    subject="fake"
    if [ -f "$here/targets/$cap.yml" ]; then
      target_args="--target $here/targets/$cap.yml --claimed"
      subject="real"
    fi
    echo "smoke.sh: conformance: $cap ${target_args:-(built-in fake)}"
    # shellcheck disable=SC2086  # target_args is empty or three words on purpose
    if $conform_cmd "$cap" $target_args >"$report_dir/conform-$cap.log" 2>&1; then
      # the suite's own verdict line (capability, checks executed) into the job log
      grep -E "^(PASS|FAIL)" "$report_dir/conform-$cap.log" | sed 's/^/smoke.sh:   /'
      echo "$cap $subject pass" >>"$conform_caps_file"
      # a pass against the built-in fake says nothing about the real container
      [ "$subject" = "fake" ] && conform_note="$conform_note $cap:fake-only"
    else
      rc=$?
      # a capability whose suite is not shipped yet is skipped; any other failure fails the run
      if conform_missing_suite "$rc" "$report_dir/conform-$cap.log" "$cap"; then
        conform_note="$conform_note $cap:no-suite"
        echo "$cap $subject no-suite" >>"$conform_caps_file"
      else
        echo "$cap $subject fail" >>"$conform_caps_file"
        conform_failure_summary "$report_dir/conform-$cap.log"
        conform_note="$conform_note $cap:FAIL($rc)"
        conform_state="fail"
        status=1
      fi
    fi
  done
  # rehearsals (e.g. the swap procedure against the real query engine) run while the stack is up
  for r in "$here"/rehearsals/*.sh; do
    [ -f "$r" ] || continue
    name=$(basename "$r" .sh)
    echo "smoke.sh: rehearsal: $name"
    if bash "$r" "$report_dir" >"$report_dir/rehearsal-$name.log" 2>&1; then
      tail -n 1 "$report_dir/rehearsal-$name.log" | sed 's/^/smoke.sh:   /'
    else
      conform_note="$conform_note rehearsal:$name:FAIL"
      conform_state="fail"
      status=1
    fi
  done
else
  conform_note="hnx conform is not available in this environment; direct checks only"
  echo "smoke.sh: $conform_note"
fi

if [ "$service_drill" -eq 1 ]; then
  echo "smoke.sh: service restore drill"
  python3 "$here/drill_service.py" --report-dir "$report_dir" -- \
    docker compose "${env_args[@]}" || status=1
fi

exit "$status"
