#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: velociraptor-check
#   kind: check
#   purpose: Decide whether the endpoint-forensics server is up, has clients enrolled and has heard from one recently, from the status file the hunt cycle writes, and whether the hunt results a site sends to the lake are all there, from the sender's status file.
#   owner: platform
#   trigger: [role:velociraptor_server]
#   inputs: the status file written by the module's hunt cycle or lake sender (the criterion's name and, optionally, a path); or --control with a recorded status file
#   outputs: one line of evidence
#   installs_to: /usr/local/libexec/homelabnext/hnx-velociraptor-check
#   invariant: [velociraptor/clients-enrolled, velociraptor/clients-fresh, velociraptor/results-in-lake, velociraptor/service-up]
#   fixture_arg: --control
#   exit:
#     "0": the property holds
#     "1": the property does not hold
#     "2": usage error (an unknown criterion)
#     "100": "could not measure (no status file, an unknown schema, or one older than its own bound: the cycle that writes it has stopped)"
"""The module's criteria. Pure: it reads one file and never contacts a server."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

STATUS_SCHEMA = "hnx-velociraptor-status/1"
DEFAULT_STATUS = "/var/lib/hnx-modules/velociraptor/status/fleet.json"
CRITERIA = ("service-up", "clients-enrolled", "clients-fresh", "results-in-lake")
LAKE_SCHEMA = "hnx-velociraptor-lake/1"
LAKE_STATUS = "/var/lib/hnx-modules/velociraptor/lake/status.json"


def results_in_lake(path, now: float) -> tuple[int, str]:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        if doc["enabled"] is False:
            return 0, ("switched off by the site's setting: nothing is sent and nothing is "
                       "claimed about the lake")  # fmt: skip
        if doc["schema"] != LAKE_SCHEMA:
            return 100, "the file is not the sender's status"
        age = now - float(doc["checked_at"])
        if age > float(doc["max_age_s"]):
            return 100, f"the status is {int(age)}s old: the sender has stopped"
        grace, hunts = float(doc["grace_s"]), doc["hunts"]
        late = sorted(
            (since, i)
            for i, h in hunts.items()
            if (since := h["pending_since"]) is not None and now - since > grace
        )
        whole = [h for h in hunts.values() if h["pending_since"] is None and h.get("rows")]
        if late:
            hunt_id = late[0][1]
            h = hunts[hunt_id]
            return 1, (
                f"{len(late)} hunts are not in the lake; the longest waiting, {hunt_id}: "
                f"{h.get('in_lake', 0)} of {h.get('rows', '?')} rows, "
                f"{h.get('bad_lines', 0)} unusable lines"
            )
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        return 100, f"cannot read the sender's status {path}: {type(e).__name__}"
    if not whole:
        return 100, "no hunt has been sent yet"
    return 0, f"{len(whole)} of {len(hunts)} hunts are in the lake, the rest within the grace time"


def criterion(name: str, path, now: float) -> tuple[int, str]:
    if name not in CRITERIA:
        return 2, f"unknown criterion {name!r}: one of {', '.join(CRITERIA)}"
    if name == "results-in-lake":
        return results_in_lake(path, now)
    try:
        s = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return 100, f"cannot read the status file {path}: {e}"
    if not isinstance(s, dict) or s.get("schema") != STATUS_SCHEMA:
        return 100, "the status file is not a velociraptor status document"
    try:
        age = now - float(s["checked_at"])
        limit = float(s.get("max_age_s", 1800))
    except (KeyError, TypeError, ValueError):
        return 100, "the status file has no usable checked_at"
    if age > limit:
        return (
            100,
            f"the status is {int(age)}s old (bound {int(limit)}s): the hunt cycle has stopped",
        )
    if name == "service-up":
        if s.get("service_up") is True and not s.get("problems"):
            return 0, "the server answers and its definitions are within the principal's rights"
        return 1, "the server is down or refused: " + "; ".join(
            map(str, s.get("problems") or ["no answer"])
        )
    total = s.get("clients_total")
    if not isinstance(total, int):
        return 100, "the fleet could not be read (clients_total is unknown)"
    if name == "clients-enrolled":
        need = int(s.get("min_clients", 1))
        if total >= max(need, 1):
            return 0, f"{total} clients enrolled"
        return 1, f"{total} clients enrolled, need {max(need, 1)}"
    seen = s.get("newest_seen_age_s")
    bound = int(s.get("stale_after_s", 900))
    if isinstance(seen, int) and seen <= bound:
        return (
            0,
            f"the newest client was heard {seen}s ago ({s.get('clients_fresh')} of {total} within {bound}s)",
        )
    return (
        1,
        f"no client heard within {bound}s (newest: {seen}s)"
        if seen is not None
        else "no client has ever been heard",
    )


def control(name: str, path: str) -> tuple[int, str]:
    """The criterion on a recorded status file, judged at the time it was written (no clock, so
    it never ages).  For positive controls: the line says it is not the live server."""
    try:
        at = float(json.loads(Path(path).read_text(encoding="utf-8"))["checked_at"])
    except (OSError, ValueError, KeyError, TypeError) as e:
        rc, text = 100, f"cannot read the recorded status file {path}: {type(e).__name__}"
    else:
        rc, text = criterion(name, path, at)
    return rc, f"CONTROL (recorded input {path}, not the live server): {text}"


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) == 3 and argv[1] == "--control" and argv[0] in CRITERIA:
        rc, text = control(argv[0], argv[2])
        print(text)
        return rc
    if not argv or len(argv) > 2 or "--control" in argv:
        print(
            f"usage: hnx-velociraptor-check <{'|'.join(CRITERIA)}> [status-file]",
            file=sys.stderr,
        )
        return 2
    default = LAKE_STATUS if argv[0] == "results-in-lake" else DEFAULT_STATUS
    rc, text = criterion(argv[0], argv[1] if len(argv) > 1 else default, time.time())
    print(text)
    return rc


if __name__ == "__main__":
    sys.exit(main())
