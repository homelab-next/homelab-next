#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: ci-pool-switch
#   kind: tool
#   purpose: Decide, from the hosted queue depth, whether the test shards should run on the lab's runner pool (HNX_CI_SHARDS_POOL on) or hosted, with a hold time so it does not flap.
#   owner: maintainers
#   trigger: [ci:ci-pool-switch/switch]
#   inputs: "the repository queued and in-progress workflow runs and their jobs (read through gh with HNX_VARS_TOKEN), the variables HNX_CI_SHARDS_POOL and HNX_POOL_LOW_SINCE"
#   outputs: "one line saying the queue depth and the decision; with --apply, the variables set through gh (needs HNX_VARS_TOKEN with Variables read and write, and Actions read)"
#   exit:
#     "0": decided (and applied when asked)
#     "1": the queue could not be read or the variable could not be set
#     "2": usage error
"""The automatic pool switch: queued hosted jobs above ``--on-above`` turn the shards onto the pool;
below ``--off-below`` for ``--hold-minutes`` in a row, back to hosted.

The pool is slower per job (about 1.3 to 1.9 times, ci.yml's notes) but has no queue, so it pays
only when the hosted queue is deep.  The decision is the pure function :func:`decide`; the state
is two repository variables: ``HNX_CI_SHARDS_POOL`` (``on`` or not) and ``HNX_POOL_LOW_SINCE``
(the time the queue first fell under the off threshold, or empty).  Setting a repository variable
needs a token with Variables read and write; the workflow's own GITHUB_TOKEN cannot (see
.github/workflows/ci-pool-switch.yml).

Usage: python tools/ci_pool_switch.py --repository OWNER/NAME [--on-above N] [--off-below N]
                                      [--hold-minutes N] [--apply]
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys

ON_ABOVE = 50
OFF_BELOW = 10
HOLD_MINUTES = 15
MIN_FREE = 6  # idle pool runners needed to turn the pool on
SATURATED = 2  # fewer idle than this and the pool relieves nothing: back to hosted


def decide(
    queued: int,
    current_on: bool,
    low_since: dt.datetime | None,
    now: dt.datetime,
    on_above: int = ON_ABOVE,
    off_below: int = OFF_BELOW,
    hold_minutes: int = HOLD_MINUTES,
    free: int = MIN_FREE,
) -> tuple[bool, dt.datetime | None, str]:
    """``(pool_on, low_since, reason)``: on above ``on_above`` queued hosted jobs; off only after
    ``hold_minutes`` of staying below ``off_below``; in between, nothing changes."""
    if not current_on:
        if queued > on_above and free < MIN_FREE:
            return (
                False,
                None,
                f"{queued} queued hosted jobs but only {free} idle pool runners (< {MIN_FREE}): hosted",
            )
        if queued > on_above:
            return True, None, f"{queued} queued hosted jobs > {on_above}: pool on"
        return False, None, f"{queued} queued hosted jobs <= {on_above}: hosted"
    if free < SATURATED:
        return (
            False,
            None,
            f"only {free} idle pool runners (< {SATURATED}): the pool is full, back to hosted",
        )
    if queued >= off_below:
        return True, None, f"{queued} queued hosted jobs >= {off_below}: pool stays on"
    since = low_since or now
    held = (now - since).total_seconds() / 60
    if held >= hold_minutes:
        return False, None, f"{queued} queued < {off_below} for {held:.0f} min: pool off"
    return (
        True,
        since,
        f"{queued} queued < {off_below} for {held:.0f} of {hold_minutes} min: pool stays on",
    )


def gh_json(*args: str) -> object:
    r = subprocess.run(["gh", "api", *args], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or f"gh exited {r.returncode}")
    return json.loads(r.stdout)


def hosted_queue(repository: str) -> int:
    """Queued jobs that wait for a hosted runner (labels without ``self-hosted``)."""
    n = 0
    for status in ("queued", "in_progress"):
        runs = gh_json(f"repos/{repository}/actions/runs?status={status}&per_page=100")[
            "workflow_runs"
        ]  # type: ignore[index]
        for run in runs:
            page = 1
            while True:
                jobs = gh_json(
                    f"repos/{repository}/actions/runs/{run['id']}/jobs?per_page=100&page={page}"
                )["jobs"]  # type: ignore[index]
                n += sum(
                    1
                    for j in jobs
                    if j["status"] == "queued" and "self-hosted" not in j.get("labels", [])
                )
                if len(jobs) < 100:
                    break
                page += 1
    return n


def idle_pool_runners(repository: str) -> int:
    """Online, idle runners labelled hnx-ci (the pool's ephemeral runners register per job, so the
    count moves); the runners list needs the token's repository Administration read."""
    n = 0
    page = 1
    while True:
        got = gh_json(f"repos/{repository}/actions/runners?per_page=100&page={page}")["runners"]  # type: ignore[index]
        n += sum(
            1
            for r in got
            if r["status"] == "online"
            and not r["busy"]
            and any(lb["name"] == "hnx-ci" for lb in r["labels"])
        )
        if len(got) < 100:
            return n
        page += 1


def get_var(repository: str, name: str) -> str:
    """The variable's value; "" when it does not exist (HTTP 404); any other failure raises, so a
    token without Variables read is an error and not a silent "pool off"."""
    r = subprocess.run(
        ["gh", "api", f"repos/{repository}/actions/variables/{name}", "--jq", ".value"],
        capture_output=True,
        text=True,
        check=False,
    )
    if r.returncode == 0:
        return r.stdout.strip()
    if "404" in r.stderr:
        return ""
    raise RuntimeError(f"could not read {name}: {r.stderr.strip() or r.returncode}")


def set_var(repository: str, name: str, value: str) -> None:
    """Set the variable, or delete it for an empty value (gh refuses an empty body)."""
    cmd = (
        ["gh", "variable", "set", name, "--repo", repository, "--body", value]
        if value
        else ["gh", "variable", "delete", name, "--repo", repository]
    )
    r = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if r.returncode != 0 and not (not value and "404" in r.stderr):
        raise RuntimeError(f"could not set {name}: {r.stderr.strip()}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repository", required=True)
    ap.add_argument("--on-above", type=int, default=ON_ABOVE)
    ap.add_argument("--off-below", type=int, default=OFF_BELOW)
    ap.add_argument("--hold-minutes", type=int, default=HOLD_MINUTES)
    ap.add_argument("--apply", action="store_true")
    ns = ap.parse_args(argv)
    now = dt.datetime.now(dt.UTC)
    try:
        queued = hosted_queue(ns.repository)
        free = idle_pool_runners(ns.repository)
        current = get_var(ns.repository, "HNX_CI_SHARDS_POOL") == "on"
        raw = get_var(ns.repository, "HNX_POOL_LOW_SINCE")
        try:
            since = dt.datetime.fromisoformat(raw) if raw else None
        except ValueError:
            since = None  # a corrupt clock starts again; it must not stop the switch for good
        pool, new_since, why = decide(
            queued, current, since, now, ns.on_above, ns.off_below, ns.hold_minutes, free
        )
        print(f"{now:%Y-%m-%dT%H:%MZ} {why} (idle pool runners {free})")
        if ns.apply:
            # the clock first: a failure between the two then leaves a clock that only delays turning off
            if new_since != since:
                set_var(
                    ns.repository, "HNX_POOL_LOW_SINCE", new_since.isoformat() if new_since else ""
                )
            if pool != current:
                set_var(ns.repository, "HNX_CI_SHARDS_POOL", "on" if pool else "off")
    except (RuntimeError, ValueError) as e:
        print(f"ci-pool-switch: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
