#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: media-qbittorrent-ban-reset
#   kind: job
#   purpose: Restart the torrent client's container once a day so its in-memory banned-peers list is cleared, but only while the VPN container it shares a network with is healthy.
#   owner: operator
#   trigger: [timer:media_automation/qbittorrent-ban-reset, role:media_automation]
#   inputs: the two container names (arguments), read through the docker command line
#   outputs: one container restart, and journal lines
#   installs_to: /usr/local/libexec/homelabnext/hnx-media-qbittorrent-ban-reset
#   exit:
#     "0": restarted, or skipped because the VPN container is not healthy
#     "1": the restart failed
"""Carried by the media-automation module (modules/media-automation/roles/media_automation/files): do not edit on the host.

The torrent client keeps the peers that failed a handshake in a banned list in memory only; left
alone it grows until every download stalls at "downloading metadata". A restart of the client
clears it. Only the client is restarted, never the VPN container it shares a network with, and
only while the VPN container is healthy: a client started while the tunnel has no network never
starts its BitTorrent side. With the VPN container not healthy (or not found) the run says so and
exits 0 without restarting; the next daily run tries again.
"""

import argparse
import subprocess
import sys


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=False)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--client", required=True, help="the torrent client's container name")
    p.add_argument("--vpn", required=True, help="the VPN container's name")
    a = p.parse_args(argv)
    r = docker("inspect", "--format", "{{.State.Health.Status}}", a.vpn)
    status = r.stdout.strip() if r.returncode == 0 else "not found"
    if status != "healthy":
        print(
            f"VPN container {a.vpn} is {status or 'unknown'}, not healthy: not restarting {a.client}"
        )
        return 0
    r = docker("restart", a.client)
    if r.returncode != 0:
        print(f"restart of {a.client} failed: {r.stderr.strip()}", file=sys.stderr)
        return 1
    print(f"restarted {a.client} (banned-peers list cleared)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
