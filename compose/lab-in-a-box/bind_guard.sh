#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: lab-bind-guard
#   kind: tool
#   purpose: Refuse to publish the lab beyond loopback unless asked and every credential is changed.
#   owner: lab-in-a-box
#   trigger: [make:lab-up, make:lab-broker, script:lab-smoke]
#   inputs: LAB_BIND and the credentials (environment, .env, .env.example), then the configuration docker compose resolves from them
#   outputs: the refusal reason on stderr
#   exit:
#     "0": safe to start
#     "3": the compose configuration could not be resolved (nothing was run)
#     "4": refused
#     "5": a published port is already bound on this host (only with --ports, and in smoke.sh)
#
# Lab-in-a-box bind guard: refuse to publish the stack beyond loopback unless the operator says so
# and every credential has been changed from its .env.example placeholder.
#
#   compose/lab-in-a-box/bind_guard.sh          # exit 0 ok, 3 cannot resolve, 4 refused
#   compose/lab-in-a-box/bind_guard.sh --ports  # the same, then the busy-port pre-flight (5)
#   . compose/lab-in-a-box/bind_guard.sh; lab_bind_guard   # from another bash script
#
# Why: with LAB_BIND set to a routable address the stack publishes OpenBao in dev mode (known root
# token, no TLS), the object-store admin API (known token), and Trino, NATS, the catalog and ntfy
# with no authentication at all. Docker publishes ports through its own firewall rules,
# ahead of ufw or firewalld, so a host firewall does not cover them.
#
# The busy-port pre-flight (lab_port_preflight, LL-550): the lab publishes fixed host ports, so
# whatever already listens on one answers the lab's checks. Once a smoke on a workstation talked
# to the real orchestration service that held the same port. The pre-flight refuses to start (exit
# 5) and names every busy port; it is a separate step so the guard's own tests do not depend on
# which ports the host has free.
#
# Two passes, and both must pass:
#
# 1. Before docker is looked at (pure bash): every line of .env.example and .env must be blank, a
#    comment or a plain KEY=value. docker compose also accepts `export KEY=v`, `KEY = v`, an
#    indented line and `KEY: v`; a guard that skipped those fell back to the .env.example default
#    (loopback) while compose published wherever the line said, so a line this pass cannot read
#    is refused, never skipped. The values are then judged the way compose interpolates them: the
#    process environment first, then .env, then .env.example.
# 2. The resolved configuration: `docker compose config` (every profile, the same --env-file
#    arguments as `make lab-up` and smoke.sh) and `config --environment` for the values. Every
#    published port must be on loopback and no service may use the host network; otherwise the
#    acknowledgement and changed credentials are required, judged on what compose resolved (a
#    placeholder is what compose resolves from .env.example alone). This is what compose will do,
#    whatever the files look like. When it cannot be resolved (no docker compose, a compose too old
#    for `config --environment` (a recent Compose v2 has it), no python3, or config fails) the
#    guard exits 3: it never passes a configuration it has not seen. `lab_bind_guard_pass1` runs
#    the first pass alone.
# 3. Off loopback, no volume that keeps a credential (the object store's key, Uptime Kuma's admin,
#    the database's superuser) may exist from an earlier run: exit 4, `make lab-down` first.

LAB_GUARD_DIR="${LAB_GUARD_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"

# strip an inline comment or the quotes from a dotenv value
_lab_env_clean() {
  local v=$1
  case "$v" in
    \"*\"*) v=${v#\"}; v=${v%%\"*} ;;
    \'*\'*) v=${v#\'}; v=${v%%\'*} ;;
    *)
      v=${v%%[[:space:]]#*}
      v=${v%"${v##*[![:space:]]}"}
      ;;
  esac
  printf '%s' "$v"
}

# FILE: status 4 (and the reason) when a line is not blank, a comment or a plain KEY=value
_lab_env_file_syntax() {
  local file=$1 line n=0
  [ -f "$file" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    line=${line%$'\r'}
    case "$line" in
      "" | "#"*) continue ;;
    esac
    if ! [[ "$line" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; then
      echo "lab-in-a-box: refusing: $file line $n is not a plain KEY=value line; docker compose" \
        "would apply it (export, spaces around '=', indentation, 'KEY: value') but this guard" \
        "cannot judge it. Write it as KEY=value." >&2
      return 4
    fi
  done <"$file"
  return 0
}

# FILE KEY: print KEY's value from a dotenv file (last assignment wins); status 1 when absent
_lab_env_file_value() {
  local file=$1 key=$2 line val="" found=1
  [ -f "$file" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line%$'\r'}
    case "$line" in
      "$key="*) val=${line#"$key="}; found=0 ;;
    esac
  done <"$file"
  [ "$found" -eq 0 ] || return 1
  _lab_env_clean "$val"
}

# KEY: the value docker compose would interpolate
_lab_effective() {
  local key=$1
  if [ -n "${!key+x}" ]; then
    printf '%s' "${!key}"
  elif ! _lab_env_file_value "$LAB_GUARD_DIR/.env" "$key"; then
    _lab_env_file_value "$LAB_GUARD_DIR/.env.example" "$key"
  fi
}

_lab_is_loopback() {
  case "$1" in
    "" | ::1 | "[::1]") return 0 ;;
    127.*)
      local rest=${1#127.}
      case "$rest" in
        *[!0-9.]* | *..* | .* | *.) return 1 ;;
      esac
      local dots=${rest//[0-9]/}
      [ "${#dots}" -eq 2 ]
      return
      ;;
  esac
  return 1
}

lab_bind_guard() {
  lab_bind_guard_pass1 || return $?
  _lab_resolved_guard || return $?
  _lab_kept_volumes_guard
}

# Three services take their credential once, on a fresh volume, and keep it after .env changes
# (the object store's key, Uptime Kuma's admin, the database's superuser), so a volume kept from an
# earlier run still accepts that run's credentials, the public .env.example placeholders included.
# Off loopback a kept volume of those is refused; `make lab-down` (down -v) first. Status 4.
_LAB_CREDENTIAL_VOLUMES="object-store-meta uptime-data postgres-data"
_lab_kept_volumes_guard() {
  local bind vol kept="" existing
  bind=$(_lab_effective LAB_BIND)
  _lab_is_loopback "$bind" && return 0
  command -v docker >/dev/null 2>&1 || return 0
  existing=$(docker volume ls -q 2>/dev/null) || return 0
  for vol in $_LAB_CREDENTIAL_VOLUMES; do
    case $'\n'"$existing"$'\n' in
      *$'\n'"hnx-lab_$vol"$'\n'*) kept="$kept hnx-lab_$vol" ;;
    esac
  done
  if [ -n "$kept" ]; then
    echo "lab-in-a-box: refusing LAB_BIND=$bind: these volumes from an earlier run keep the" \
      "credentials they were created with (possibly the public .env.example placeholders):$kept." \
      "Run make lab-down (docker compose down -v) first." >&2
    return 4
  fi
  return 0
}

# Export every variable of .env.example and .env, each with the value the guard judged
# (_lab_effective: the environment, then .env, then .env.example). For a script that runs after
# the guard: it must not run the files as bash (`LAB_X=1;LAB_BIND=0.0.0.0` or a token holding a `;`
# reads differently there than in compose's parser, and the exported value beats --env-file).
lab_export_effective_env() {
  local file line key
  for file in "$LAB_GUARD_DIR/.env.example" "$LAB_GUARD_DIR/.env"; do
    [ -f "$file" ] || continue
    while IFS= read -r line || [ -n "$line" ]; do
      line=${line%$'\r'}
      [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)= ]] || continue
      key=${BASH_REMATCH[1]}
      export "$key=$(_lab_effective "$key")"
    done <"$file"
  done
}

# pass 1 alone (no docker): the dotenv syntax, then the values as written; 0 or 4
lab_bind_guard_pass1() {
  _lab_env_file_syntax "$LAB_GUARD_DIR/.env.example" || return 4
  _lab_env_file_syntax "$LAB_GUARD_DIR/.env" || return 4
  _lab_bind_guard_values
}

# pass 1: the values as written (see the header)
_lab_bind_guard_values() {
  local bind ack key line example_value placeholders=""
  bind=$(_lab_effective LAB_BIND)
  _lab_is_loopback "$bind" && return 0
  ack=$(_lab_effective LAB_I_UNDERSTAND_UNAUTHENTICATED)
  if [ "$ack" != "1" ]; then
    echo "lab-in-a-box: refusing LAB_BIND=$bind: the stack is unauthenticated (OpenBao in dev mode" \
      "with a known root token, an unauthenticated query engine, bus and catalog) and docker's" \
      "port publishing bypasses the host firewall. Keep LAB_BIND on loopback, or set" \
      "LAB_I_UNDERSTAND_UNAUTHENTICATED=1 and replace every credential in .env." >&2
    return 4
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    key=${line%%=*}
    case "$key" in
      LAB_PORT_* | "#"* | "") continue ;;
      *PASSWORD* | *SECRET* | *TOKEN* | *_KEY | *_KEY_*) ;;
      *) continue ;;
    esac
    example_value=$(_lab_env_clean "${line#*=}")
    if [ "$(_lab_effective "$key")" = "$example_value" ]; then
      placeholders="$placeholders $key"
    fi
  done <"$LAB_GUARD_DIR/.env.example"
  if [ -n "$placeholders" ]; then
    echo "lab-in-a-box: refusing LAB_BIND=$bind while these still equal their .env.example" \
      "placeholder:$placeholders. Set real values in compose/lab-in-a-box/.env first." >&2
    return 4
  fi
  # the controller's job API is the one authenticated door off loopback: its bearer token has
  # to be long enough not to be guessed (32 characters, say 16 random bytes in hex). A minimum
  # length, not an entropy check; this is the early message on the literal text, and pass 2
  # checks the value compose resolves (a ${VAR} in .env)
  local token
  token=$(_lab_effective LAB_ORCHESTRATOR_TOKEN)
  if [ "${#token}" -lt 32 ]; then
    echo "lab-in-a-box: refusing LAB_BIND=$bind: LAB_ORCHESTRATOR_TOKEN is ${#token} characters;" \
      "give it at least 32 (openssl rand -hex 16) in compose/lab-in-a-box/.env." >&2
    return 4
  fi
  return 0
}

# pass 2: what docker compose resolves (see the header); 0 ok, 3 cannot resolve, 4 refused
_lab_resolved_guard() {
  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    echo "lab-in-a-box: cannot resolve the compose configuration: docker with the compose" \
      "plugin is required; nothing was run" >&2
    return 3
  fi
  local help
  help=$(docker compose config --help 2>/dev/null)
  if [[ "$help" != *--environment* ]]; then
    echo "lab-in-a-box: cannot resolve the compose configuration: this docker compose has no" \
      "'config --environment' (a recent Compose v2 is required); nothing was run" >&2
    return 3
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    echo "lab-in-a-box: cannot judge the resolved compose configuration: python3 is required;" \
      "nothing was run" >&2
    return 3
  fi
  python3 -I -c "$_LAB_RESOLVED_JUDGE" "$LAB_GUARD_DIR"
}

# the judge of pass 2 (Python, read with the builtin read so no external command is needed)
read -r -d '' _LAB_RESOLVED_JUDGE <<'PY' || true
import json
import os
import re
import subprocess
import sys

lab = sys.argv[1]
CANNOT, REFUSED = 3, 4
CREDENTIAL = re.compile(r"^LAB_(?!PORT_).*(PASSWORD|SECRET|TOKEN|_KEY$|_KEY_)")
OCTET = r"(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
LOOPBACK = re.compile(r"127(\.%s){3}|::1|\[::1\]" % OCTET)


def cannot(why):
    print(f"lab-in-a-box: cannot resolve the compose configuration ({why}); nothing was run",
          file=sys.stderr)
    sys.exit(CANNOT)


def compose(env_files, *args, env=None):
    argv = ["docker", "compose"]
    for f in env_files:
        argv += ["--env-file", f]
    argv += ["-f", os.path.join(lab, "docker-compose.yml"), "--profile", "*", "config", *args]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        cannot(exc.__class__.__name__)
    if proc.returncode != 0:
        cannot((proc.stderr.strip().splitlines() or ["no output"])[-1])
    return proc.stdout


def environment(text):
    out = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            out[key] = value
    return out


example = os.path.join(lab, ".env.example")
files = [example] + [f for f in [os.path.join(lab, ".env")] if os.path.isfile(f)]
try:
    config = json.loads(compose(files, "--format", "json"))
except ValueError:
    cannot("config printed no JSON")
if not isinstance(config, dict) or not isinstance(config.get("services"), dict):
    cannot("no services in the resolved configuration")
effective = environment(compose(files, "--environment"))
# the placeholders: what compose resolves from .env.example alone, with no LAB_ variable around
bare = {k: v for k, v in os.environ.items() if not k.startswith("LAB_")}
placeholders = environment(compose([example], "--environment", env=bare))

exposed = []
for name, svc in sorted(config["services"].items()):
    if str(svc.get("network_mode", "")) == "host":
        exposed.append(f"{name} (network_mode: host)")
    for port in svc.get("ports") or []:
        if not isinstance(port, dict):
            exposed.append(f"{name} {port!r}")
            continue
        host_ip = str(port.get("host_ip") or "")
        if not LOOPBACK.fullmatch(host_ip):
            exposed.append(f"{name} {host_ip or '*'}:{port.get('published', '?')}")
if not exposed:
    sys.exit(0)
shown = ", ".join(exposed[:6]) + (" ..." if len(exposed) > 6 else "")
if effective.get("LAB_I_UNDERSTAND_UNAUTHENTICATED") != "1":
    print(f"lab-in-a-box: refusing: the resolved compose configuration publishes {shown} beyond"
          " loopback and LAB_I_UNDERSTAND_UNAUTHENTICATED is not 1: the stack is"
          " unauthenticated, so keep every published port on loopback.", file=sys.stderr)
    sys.exit(REFUSED)
same = sorted(k for k, v in placeholders.items() if CREDENTIAL.search(k) and effective.get(k) == v)
if same:
    print(f"lab-in-a-box: refusing: the resolved compose configuration publishes {shown} beyond"
          f" loopback while these resolve to their .env.example placeholder: {' '.join(same)}."
          " Set real values in compose/lab-in-a-box/.env first.", file=sys.stderr)
    sys.exit(REFUSED)
# the controller's job API is the one authenticated door off loopback: its bearer token, as
# compose resolves it (a ${VAR} in .env expands here, which pass 1's literal text cannot see),
# must be at least 32 characters. A minimum length, not an entropy check: any character counts,
# padding spaces included (the entrypoint strips newlines only). The secret judged is the
# one the controller service itself mounts where its entrypoint reads the token
# (/run/secrets/orchestrator-token), and the variable the one that secret reads: no name is assumed
# here, so neither another service's secret nor another variable can stand in for it. The
# controller is found by every mark it has (name, image, entrypoint, its API port), and nothing
# may be mounted over /run/secrets in it.
TOKEN_TARGET = "/run/secrets/orchestrator-token"
SECRETS_DIR = "/run/secrets"
#: the controller's job API port in its container (docker-compose.yml, its healthcheck)
API_PORT = 8088


def _is_controller(name, svc):
    """The controller service, by any of its marks, so a renamed copy is judged too: its name, its
    image (hnx-lab-orchestrator), the Dockerfile it is built from, its entrypoint
    (/app/entrypoint.sh), or a published port that is the controller's API port in the container."""
    image = str(svc.get("image") or "").rsplit("/", 1)[-1]
    image = image.split("@", 1)[0].split(":", 1)[0]
    build = svc.get("build") if isinstance(svc.get("build"), dict) else {"context": svc.get("build")}
    # the folder the build names, from either half: context ../.. with orchestrator/Dockerfile, or
    # context ./orchestrator with the default file name
    recipe = f"{build.get('context') or ''}/{build.get('dockerfile') or 'Dockerfile'}"
    argv = [str(a) for k in ("entrypoint", "command") for a in (svc.get(k) or [])]
    ports = [p.get("target") for p in svc.get("ports") or [] if isinstance(p, dict)]
    return (
        name == "orchestrator"
        or image == "hnx-lab-orchestrator"
        or recipe.endswith("/orchestrator/Dockerfile")
        or "/app/entrypoint.sh" in argv
        or API_PORT in ports
        or str(API_PORT) in [str(p) for p in ports]
    )


def _under_secrets(target):
    target = str(target or "").rstrip("/") or "/"
    return target == SECRETS_DIR or target.startswith(SECRETS_DIR + "/") or target in ("/run", "/")


for cname, csvc in sorted(config["services"].items()):
    if not isinstance(csvc, dict) or not _is_controller(cname, csvc):
        continue
    # a volume, bind or tmpfs at /run/secrets or above it replaces the file compose gives
    shadows = [
        str(v.get("target"))
        for v in csvc.get("volumes") or []
        if isinstance(v, dict) and _under_secrets(v.get("target"))
    ] + [
        str(t).split(":", 1)[0]
        for t in ([csvc["tmpfs"]] if isinstance(csvc.get("tmpfs"), str) else csvc.get("tmpfs") or [])
        if _under_secrets(str(t).split(":", 1)[0])
    ]
    if shadows:
        print(f"lab-in-a-box: refusing: the resolved compose configuration publishes {shown} beyond"
              f" loopback and the controller service {cname} mounts {', '.join(shadows)} over"
              f" {SECRETS_DIR}, where its job API token is read from.", file=sys.stderr)
        sys.exit(REFUSED)
    mounted = [
        m.get("source")
        for m in csvc.get("secrets") or []
        if isinstance(m, dict)
        and (m.get("target") or m.get("source")) in (TOKEN_TARGET, "orchestrator-token")
    ]
    secret = (config.get("secrets") or {}).get(mounted[0]) if len(mounted) == 1 else None
    var = secret.get("environment") if isinstance(secret, dict) else None
    if not isinstance(var, str) or not var:
        print(f"lab-in-a-box: refusing: the resolved compose configuration publishes {shown} beyond"
              f" loopback and the secret the controller service {cname} mounts at"
              f" {TOKEN_TARGET} is not one secret read from an environment variable, so its"
              " length cannot be checked.", file=sys.stderr)
        sys.exit(REFUSED)
    token = effective.get(var, "")
    if len(token) < 32:
        print(f"lab-in-a-box: refusing: the resolved compose configuration publishes {shown} beyond"
              f" loopback while {var} (the {cname} service's {mounted[0]} secret) resolves to"
              f" {len(token)} characters; give it at least 32 (openssl rand -hex 16) in"
              " compose/lab-in-a-box/.env.", file=sys.stderr)
        sys.exit(REFUSED)
print(f"lab-in-a-box: WARNING: publishing {shown}; the query engine, bus, catalog and notify"
      " services have no authentication and OpenBao runs in dev mode", file=sys.stderr)
PY

# lab_port_preflight: exit 5 (naming each port) when a published host port (every LAB_PORT_* of
# .env.example, with the value compose would use) is already bound on LAB_BIND or loopback. The
# test is a bind attempt in python3 (a connect would hang on a host that drops packets to closed
# ports); an address this host does not own, or a privileged port, is not judged. A stack of this
# lab left up by --keep holds the same ports: make lab-down first.
lab_port_preflight() {
  local line key port bind pairs=()
  bind=$(_lab_effective LAB_BIND)
  # an empty LAB_BIND means loopback; python3 below names it from INADDR_LOOPBACK (no literal here)
  while IFS= read -r line || [ -n "$line" ]; do
    key=${line%%=*}
    case "$key" in LAB_PORT_*) ;; *) continue ;; esac
    port=$(_lab_effective "$key")
    [[ "$port" =~ ^[0-9]+$ ]] && pairs+=("$key=$port")
  done <"$LAB_GUARD_DIR/.env.example"
  command -v python3 >/dev/null 2>&1 || return 0  # the resolved pass needs python3 anyway
  local busy
  busy=$(python3 -I -c '
import socket, struct, sys
loopback = socket.inet_ntoa(struct.pack("!I", socket.INADDR_LOOPBACK))
bind = sys.argv[1] or loopback
busy = []
for pair in sys.argv[2:]:
    key, _, port = pair.partition("=")
    for host in dict.fromkeys([bind, loopback]):
        s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
        try:
            s.bind((host, int(port)))
        except OSError as exc:
            if exc.errno == 98:  # EADDRINUSE
                busy.append(pair)
                break
        finally:
            s.close()
print(" ".join(busy))
' "$bind" "${pairs[@]}")
  if [ -n "$busy" ]; then
    echo "lab-in-a-box: refusing to start: these published ports are already bound on this host:" \
      "$busy. Whatever listens there would answer the lab's checks instead of the lab's own" \
      "container (LL-550). Stop it, run make lab-down if an earlier lab is still up, or set the" \
      "LAB_PORT_* variable to a free port in compose/lab-in-a-box/.env." >&2
    return 5
  fi
  return 0
}

# run directly (not sourced): act as a command
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  lab_bind_guard || exit $?
  if [ "${1:-}" = "--ports" ]; then
    lab_port_preflight
    exit $?
  fi
  exit 0
fi
