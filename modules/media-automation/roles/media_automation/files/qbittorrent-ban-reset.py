#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: media-qbittorrent-ban-reset
#   kind: job
#   purpose: Restart the torrent client's container once a day so its in-memory banned-peers list is cleared, and after the VPN tunnel was rebuilt under it, but only while the VPN container it shares a network with is healthy.
#   owner: operator
#   trigger: [timer:media_automation/qbittorrent-ban-reset, timer:media_automation/tunnel-check, role:media_automation]
#   inputs: the two container names (arguments), the tunnel's interface number (read through the docker command line), the state file
#   outputs: at most one container restart, the state file, and journal lines
#   installs_to: /usr/local/libexec/homelabnext/hnx-media-qbittorrent-ban-reset
#   exit:
#     "0": restarted, nothing to do, or skipped (VPN container not healthy, or something could not be read)
#     "1": the restart failed, or the state file could not be written
"""Carried by the media-automation module (modules/media-automation/roles/media_automation/files): do not edit on the host.

The torrent client keeps the peers that failed a handshake in a banned list in memory only; left
alone it grows until every download stalls at "downloading metadata". A restart of the client
clears it. Only the client is restarted, never the VPN container it shares a network with, and
only while the VPN container is healthy: a client started while the tunnel has no network never
starts its BitTorrent side. With the VPN container not healthy (or not found) the run says so and
exits 0 without restarting; the next daily run tries again.

The VPN container may rebuild its tunnel interface without restarting, and the client then stays
bound to the interface that is gone. The interface number goes up at each rebuild. With --state the
number and the client's start time are written after every restart; with --if-tunnel-changed the
client is restarted only when the number differs from the written one and was the same at two reads.
A client that somebody else started after the tunnel was built is left alone and only noted.
"""

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime

SETTLE_SECONDS = 60


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=False)


def answer(*args):
    """What a docker command printed, or None when it failed or printed nothing."""
    r = docker(*args)
    return (r.stdout.strip() or None) if r.returncode == 0 else None


def health(vpn):
    return answer("inspect", "--format", "{{.State.Health.Status}}", vpn) or "not found"


def number_from(*args):
    out = answer(*args)
    return int(out) if out and out.isdigit() else None


def tunnel_number(vpn, interface):
    return number_from("exec", vpn, "cat", f"/sys/class/net/{interface}/ifindex")


def tunnel_built(vpn, interface):
    """Epoch seconds of the interface's sysfs folder: never earlier than the interface itself."""
    return number_from("exec", vpn, "stat", "-L", "-c", "%Y", f"/sys/class/net/{interface}")


def started_at(client):
    return answer("inspect", "--format", "{{.State.StartedAt}}", client)


def epoch(stamp):
    """Docker's UTC time stamp, to the second."""
    try:
        return datetime.fromisoformat(stamp[:19]).replace(tzinfo=UTC).timestamp()
    except ValueError:
        return None


def read_state(path):
    """The written state; {} when there is none yet, None when it cannot be read."""
    try:
        with open(path, encoding="utf-8") as f:
            state = json.load(f)
        return {"ifindex": int(state["ifindex"]), "started_at": str(state["started_at"])}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def write_state(path, number, started):
    try:
        with open(f"{path}.tmp", "w", encoding="utf-8") as f:
            json.dump({"ifindex": number, "started_at": started}, f)
        os.replace(f"{path}.tmp", path)
    except OSError as e:
        print(f"the state file {path} could not be written: {e}", file=sys.stderr)
        return 1
    return 0


def restart(a, number, why):
    """Restart the client; with --state, note the tunnel number and the new start time."""
    r = docker("restart", a.client)
    if r.returncode != 0:
        print(f"restart of {a.client} failed: {r.stderr.strip()}", file=sys.stderr)
        return 1
    print(f"restarted {a.client} ({why})")
    if not a.state:
        return 0
    started = started_at(a.client)
    if number is None or started is None:
        print("the tunnel number or the client's start time could not be read: state not written")
        return 0
    return write_state(a.state, number, started)


def check_tunnel(a, sleep):
    number = tunnel_number(a.vpn, a.interface)
    started = started_at(a.client)
    state = read_state(a.state)
    if number is None or started is None or state is None:
        print(
            "the tunnel number, the client's start time or the state file could not be read: "
            f"not restarting {a.client}"
        )
        return 0
    if not state:
        print("no state yet: writing it")
        return write_state(a.state, number, started)
    if started != state["started_at"]:
        # somebody else started the client: bound to this tunnel only if that was after it was built
        if number == state["ifindex"]:
            return write_state(a.state, number, started)
        built = tunnel_built(a.vpn, a.interface)
        client_start = epoch(started)
        if built is None or client_start is None:
            print(f"the tunnel's or the client's age could not be read: not restarting {a.client}")
            return 0
        if client_start > built:
            print(f"{a.client} was started after the tunnel was rebuilt: writing the state")
            return write_state(a.state, number, started)
    elif number == state["ifindex"]:
        return 0
    sleep(SETTLE_SECONDS)
    if tunnel_number(a.vpn, a.interface) != number or health(a.vpn) != "healthy":
        print(f"the tunnel is still changing: not restarting {a.client}")
        return 0
    return restart(a, number, "the VPN tunnel was rebuilt")


def main(argv=None, sleep=time.sleep):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--client", required=True, help="the torrent client's container name")
    p.add_argument("--vpn", required=True, help="the VPN container's name")
    p.add_argument("--state", help="file that keeps the tunnel number and the client's start time")
    p.add_argument("--interface", default="tun0", help="the tunnel interface in the VPN container")
    p.add_argument(
        "--if-tunnel-changed",
        action="store_true",
        help="restart only after the tunnel was rebuilt (needs --state)",
    )
    a = p.parse_args(argv)
    if a.if_tunnel_changed and not a.state:
        p.error("--if-tunnel-changed needs --state")
    status = health(a.vpn)
    if status != "healthy":
        print(f"VPN container {a.vpn} is {status}, not healthy: not restarting {a.client}")
        return 0
    if a.if_tunnel_changed:
        return check_tunnel(a, sleep)
    number = tunnel_number(a.vpn, a.interface) if a.state else None
    return restart(a, number, "banned-peers list cleared")


if __name__ == "__main__":
    sys.exit(main())
