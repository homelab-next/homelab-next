#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The run steps of CI's `agent-runtime-hermes-install` job (ADR-0051 decision 11;
# modules/agent-runtime-hermes/README.md, "Installing on a guest"): the module's role converges in
# a throwaway Debian 13 container that has no network and no Python of the pinned version, from
# the bundle the control node built, and what it installed is what the module pins. A workstation
# with docker runs it the same way.
#
#   tools/agent_runtime_hermes_install.sh up        start the guest (the image by tag and digest),
#                                                   give it a Python and Ansible of its
#                                                   distribution's own, then take its network away
#                                                   and prove it is gone
#   tools/agent_runtime_hermes_install.sh converge  readiness and the role, then the role again
#                                                   (which must change nothing), then --tags validate
#   tools/agent_runtime_hermes_install.sh digest    outside the guest: the installed tree's digest,
#                                                   by this checkout's own code, is the manifest's
#                                                   last patched_sha256; the release is root's and
#                                                   nothing in it is writable by a group or others
#   tools/agent_runtime_hermes_install.sh down      empty the prefix (through the guest: its files
#                                                   are root's) and remove the guest
#
# Environment:
#   HNX_PY   this checkout's interpreter with the core extra (digest only)
#   BUNDLE   the bundle (tools/agent_runtime_hermes.py bundle --out), an absolute path
#   PREFIX   an absolute directory of this run's own, missing or empty: the role's
#            agent_runtime_hermes_prefix, mounted in the guest at the same path, so a release's
#            absolute paths also hold outside it (the suite then runs against it)
#   GUEST    the container's name (default hnx-agent-runtime-guest)
#
# hnx-script:
#   id: agent-runtime-hermes-install-ci
#   kind: tool
#   purpose: Converge the agent runtime's role twice in a Debian 13 container without a network, and hold the installed tree's digest to the module's manifest from outside the container.
#   owner: maintainers
#   trigger: [ci:ci/agent-runtime-hermes-install, make:agent-runtime-hermes-install]
#   inputs: HNX_PY, BUNDLE, PREFIX, GUEST; docker; the network for `up` only (the image, the distribution's packages)
#   outputs: the release under PREFIX; a verdict line per step
#   exit:
#     "0": the step passed
#     "1": a setting is missing, the guest kept a network, a run failed, the second run changed something, or a digest, an owner or a mode is not what is pinned
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
guest=${GUEST:-hnx-agent-runtime-guest}
# Debian 13, whose own Python is 3.13: the tag and the digest move together
image="debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
module=modules/agent-runtime-hermes

die() { echo "agent-runtime-install: $*" >&2; exit 1; }
need() { [[ -n "${!1:-}" ]] || die "$1 is not set"; }
abs() { [[ "${!1}" == /* ]] || die "$1 must be an absolute path"; }

cmd_up() {
  need BUNDLE; need PREFIX; abs BUNDLE; abs PREFIX
  [[ -f "$BUNDLE" ]] || die "$BUNDLE is not a file: build the bundle first"
  mkdir -p "$PREFIX"
  [[ -z "$(ls -A "$PREFIX")" ]] || die "$PREFIX is not empty"
  docker run -d --name "$guest" \
    -v "$repo:/repo:ro" -v "$(dirname "$BUNDLE"):/bundle:ro" -v "$PREFIX:$PREFIX" \
    "$image" sleep infinity >/dev/null
  # the distribution's own Python and Ansible, as a guest and a control node have them
  docker exec -e DEBIAN_FRONTEND=noninteractive "$guest" sh -c \
    'apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 ansible-core >/dev/null'
  docker exec "$guest" python3 --version
  docker exec "$guest" ansible --version | head -1
  docker network disconnect bridge "$guest"
  # no interface but loopback is left, so nothing the role runs can reach a package index
  docker exec "$guest" python3 -I -c \
    'import socket, sys; sys.exit([n for _, n in socket.if_nameindex()] != ["lo"])' \
    || die "the guest still has a network interface"
  [[ "$(docker inspect -f '{{len .NetworkSettings.Networks}}' "$guest")" == 0 ]] \
    || die "the guest is still on a network"
  echo "agent-runtime-install: guest $guest is up, without a network"
}

play() {  # play NAME [ansible-playbook arguments]: one run in the guest, its output kept
  local name=$1; shift
  docker exec \
    -e ANSIBLE_ROLES_PATH="/repo/$module/roles" -e ANSIBLE_NOCOLOR=1 \
    -e ANSIBLE_LOCALHOST_WARNING=False -e ANSIBLE_HOME=/root/.ansible \
    -e ANSIBLE_ERROR_ON_UNDEFINED_VARS=True \
    "$guest" ansible-playbook -i localhost, /root/play.yml \
      -e agent_runtime_hermes_logical_id=agent-runtime \
      -e "agent_runtime_hermes_bundle=/bundle/$(basename "$BUNDLE")" \
      -e "agent_runtime_hermes_prefix=$PREFIX" "$@" | tee "$out/$name.log"
}

cmd_converge() {
  need BUNDLE; need PREFIX; abs BUNDLE; abs PREFIX
  out=$(mktemp -d)
  docker exec -i "$guest" sh -c 'cat > /root/play.yml' <<'EOF'
- hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - name: Preflight
      ansible.builtin.include_role: {name: agent_runtime_hermes, tasks_from: readiness}
      tags: [always]
    - name: Converge
      ansible.builtin.include_role: {name: agent_runtime_hermes}
      tags: [always]
EOF
  play first
  grep -Eq 'changed=[1-9][0-9]* .*failed=0' "$out/first.log" || die "the first run installed nothing"
  play second
  grep -Eq 'changed=0 .*failed=0' "$out/second.log" || die "the second run changed something"
  play validate --tags validate
  grep -Eq 'changed=0 .*failed=0' "$out/validate.log" || die "--tags validate changed something"
  grep -q 'tree sha256' "$out/validate.log" || die "--tags validate did not audit the release"
  rm -r -- "$out"
  echo "agent-runtime-install: converged; the second run and --tags validate changed nothing"
}

cmd_digest() {
  need HNX_PY; need PREFIX; abs PREFIX
  "$HNX_PY" -I - "$repo" "$PREFIX" <<'EOF'
import os
import stat
import sys
from pathlib import Path

repo, prefix = Path(sys.argv[1]), Path(sys.argv[2])
sys.path.insert(0, str(repo))
import yaml

from homelabnext.modules.patches import tree_sha256

want = yaml.safe_load((repo / "modules/agent-runtime-hermes/module.yml").read_text())["patches"][-1][
    "patched_sha256"
]
release = (prefix / "current").resolve()
if release.parent != prefix / "releases":
    sys.exit(f"agent-runtime-install: {prefix}/current is not a release")
got = tree_sha256(release / "tree")
if got != want:
    sys.exit(f"agent-runtime-install: the installed tree is {got}, the manifest's patched tree is {want}")
loose = 0
for here, dirs, names in os.walk(release, followlinks=False):
    for name in [".", *dirs, *names]:
        st = os.lstat(os.path.join(here, name))
        if st.st_uid != 0 or st.st_gid != 0 or (not stat.S_ISLNK(st.st_mode) and st.st_mode & 0o022):
            loose += 1
if loose:
    sys.exit(f"agent-runtime-install: {loose} entries of the release are not root's, or are writable by others")
print(f"agent-runtime-install: release {release.name}: the installed tree is the manifest's patched tree ({got}); all of it is root's and read-only to everyone else")
EOF
}

cmd_down() {
  need PREFIX; abs PREFIX
  # the release is root's: empty the prefix from inside the guest, then remove the guest
  docker exec "$guest" find "$PREFIX" -mindepth 1 -delete || true
  docker rm -f "$guest" >/dev/null
  echo "agent-runtime-install: guest $guest removed"
}

case "${1:-}" in
  up) cmd_up ;;
  converge) cmd_converge ;;
  digest) cmd_digest ;;
  down) cmd_down ;;
  *) die "usage: $0 up|converge|digest|down" ;;
esac
