# SPDX-License-Identifier: Apache-2.0
"""``hnx github-usage check``: the soft second layer behind the organization's $0 budgets.

The hard layer is a set of $0 "stop usage" budgets set in the GitHub settings.  This check reads,
read-only, three endpoints and says whether the money rules still hold:

* ``organizations/ORG/settings/billing/usage`` for the current month (net and gross amounts per row);
* ``orgs/ORG/audit-log?phrase=action:billing`` (the only way to watch the budgets without the
  ``admin:org`` scope);
* ``orgs/ORG/repos?type=private`` (a usage row does not say whether its repository is private, and
  public repositories show a large gross that is wholly discounted).

Rules.  Any net amount above $0 is a **high** finding.  A budget event of ``billing.budget_update`` or
``billing.budget_delete``, or any budget event whose ``target_amount`` is not 0 or whose
``budget_limit_type`` is not ``PreventFurtherUsage``, is a **high** finding.  The gross amount of
private-repository usage (rows with no repository count too) at or above ``--warn-at`` times
``--included`` is a **warning**.  Any API error is "could not measure": exit 2, never green.

Exit codes: 0 clean or warnings only (a warning is for the notifier, not a failure; read ``--json``),
1 at least one high finding, 2 could not measure or bad usage.  Note the repository's usual ``>=100``
for "could not measure" is not used here; the operator asked for 2.

The token comes from ``GH_TOKEN`` or ``GITHUB_TOKEN``; with neither set the check runs ``gh api``.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from . import _http

API = "https://api.github.com"
HARD_STOP = "PreventFurtherUsage"
BUDGET_CHANGES = ("billing.budget_update", "billing.budget_delete")
MAX_PAGES = 20
EPSILON = 1e-9


class CouldNotMeasure(Exception):
    """An endpoint answered with an error (403, 404, 5xx, no network) or with an unreadable body."""


Fetch = Callable[[str], Any]


@dataclass
class Report:
    org: str
    month: str
    included: float
    charged: float = 0.0
    private_gross: float = 0.0
    high: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    budgets_seen: int = 0

    def to_json(self) -> dict[str, Any]:
        return {
            "org": self.org,
            "month": self.month,
            "included": self.included,
            "charged": round(self.charged, 6),
            "private_gross": round(self.private_gross, 6),
            "budget_events_seen": self.budgets_seen,
            "high": self.high,
            "warnings": self.warnings,
            "status": "high" if self.high else "warning" if self.warnings else "clean",
        }


def rest_fetch(token: str) -> Fetch:
    """GET ``path`` (with query) on the API with a bearer token; https only, no redirect, no proxy."""
    opener = _http.credential_opener()

    def get(path: str) -> Any:
        req = urllib.request.Request(
            f"{API}/{path}",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            with opener.open(req, timeout=30) as resp:
                return json.loads(_http.read_bounded(resp, 8 << 20))
        except urllib.error.HTTPError as exc:
            raise CouldNotMeasure(f"{path.split('?')[0]}: HTTP {exc.code}") from exc
        except (OSError, ValueError) as exc:
            raise CouldNotMeasure(f"{path.split('?')[0]}: {exc}") from exc

    return get


def gh_fetch() -> Fetch:
    """The same GET through the ``gh`` client's own login."""

    def get(path: str) -> Any:
        try:
            done = subprocess.run(
                ["gh", "api", path], capture_output=True, text=True, timeout=60, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise CouldNotMeasure(f"{path.split('?')[0]}: {exc}") from exc
        if done.returncode != 0:
            why = (done.stderr or done.stdout).strip().splitlines()
            raise CouldNotMeasure(f"{path.split('?')[0]}: {why[0] if why else 'gh api failed'}")
        try:
            return json.loads(done.stdout)
        except ValueError as exc:
            raise CouldNotMeasure(f"{path.split('?')[0]}: unreadable body") from exc

    return get


def _pages(fetch: Fetch, path: str) -> list[Any]:
    sep = "&" if "?" in path else "?"
    out: list[Any] = []
    for page in range(1, MAX_PAGES + 1):
        chunk = fetch(f"{path}{sep}per_page=100&page={page}")
        if not isinstance(chunk, list):
            raise CouldNotMeasure(f"{path.split('?')[0]}: expected a list")
        out.extend(chunk)
        if len(chunk) < 100:
            return out
    raise CouldNotMeasure(f"{path.split('?')[0]}: more than {MAX_PAGES} pages")


def _num(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return 0.0
    return float(value)


def check(
    fetch: Fetch,
    org: str,
    *,
    included: float,
    warn_at: float,
    month: str | None = None,
    now: datetime | None = None,
) -> Report:
    now = now or datetime.now(UTC)
    month = month or f"{now.year:04d}-{now.month:02d}"
    year, mon = month.split("-")
    report = Report(org=org, month=month, included=included)
    quoted = urllib.parse.quote(org, safe="")

    usage = fetch(
        f"organizations/{quoted}/settings/billing/usage?year={int(year)}&month={int(mon)}"
    )
    items = usage.get("usageItems") if isinstance(usage, dict) else None
    if not isinstance(items, list):
        raise CouldNotMeasure("usage: no usageItems list in the answer")
    private = {
        r["name"]
        for r in _pages(fetch, f"orgs/{quoted}/repos?type=private")
        if isinstance(r, Mapping) and isinstance(r.get("name"), str)
    }
    for row in items:
        if not isinstance(row, Mapping):
            raise CouldNotMeasure("usage: a row is not an object")
        net = _num(row.get("netAmount"))
        repo = row.get("repositoryName")
        if net > EPSILON:
            report.high.append(
                f"net charge ${net:.2f}: {row.get('product')} / {row.get('sku')}"
                f" / {repo or 'no repository'}"
            )
        report.charged += max(net, 0.0)
        if not repo or repo in private:
            report.private_gross += _num(row.get("grossAmount"))
    if report.private_gross >= warn_at * included - EPSILON and report.private_gross > 0:
        report.warnings.append(
            f"private-repository usage ${report.private_gross:.2f} is at or above "
            f"{warn_at:.0%} of ${included:.0f} included"
        )

    events = _pages(fetch, f"orgs/{quoted}/audit-log?phrase=action:billing")
    for ev in events:
        if not isinstance(ev, Mapping):
            raise CouldNotMeasure("audit log: an event is not an object")
        action = str(ev.get("action", ""))
        if not action.startswith("billing.budget_"):
            continue
        report.budgets_seen += 1
        where = f"{action} on {ev.get('pricing_target_id') or ev.get('target_id') or '?'}"
        who = ev.get("actor") or "unknown actor"
        if action in BUDGET_CHANGES:
            report.high.append(f"budget changed: {where} by {who}")
        amount = ev.get("target_amount")
        limit = ev.get("budget_limit_type")
        if action != "billing.budget_delete" and (
            (amount is not None and _num(amount) != 0) or (limit not in (None, HARD_STOP))
        ):
            report.high.append(
                f"budget not a $0 hard stop: {where} target_amount={amount} "
                f"budget_limit_type={limit} by {who}"
            )
    return report


def render(report: Report) -> str:
    lines = [
        f"${report.charged:.2f} charged, ${report.private_gross:.2f} of ${report.included:.0f} included"
    ]
    lines += [f"HIGH: {h}" for h in report.high]
    lines += [f"WARNING: {w}" for w in report.warnings]
    return "\n".join(lines)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hnx github-usage", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="net charges, private-repository use and budget changes")
    c.add_argument("--org", required=True)
    c.add_argument("--included", type=float, default=300.0, help="dollars of included compute")
    c.add_argument("--warn-at", type=float, default=0.5, help="warn at this share of --included")
    c.add_argument("--month", help="YYYY-MM (default: the current UTC month)")
    c.add_argument("--json", action="store_true", help="print JSON")
    return p


def main(
    argv: Sequence[str], *, fetch: Fetch | None = None, env: Mapping[str, str] | None = None
) -> int:
    args = _parser().parse_args(list(argv))
    env = os.environ if env is None else env
    if args.included <= 0 or not 0 < args.warn_at <= 1:
        print(
            "hnx github-usage: --included must be above 0 and --warn-at in (0, 1]", file=sys.stderr
        )
        return 2
    if args.month is not None:
        ok = len(args.month) == 7 and args.month[4] == "-" and args.month.replace("-", "").isdigit()
        if not ok or not 1 <= int(args.month[5:]) <= 12:
            print("hnx github-usage: --month is YYYY-MM", file=sys.stderr)
            return 2
    if fetch is None:
        token = env.get("GH_TOKEN") or env.get("GITHUB_TOKEN")
        fetch = rest_fetch(token) if token else gh_fetch()
    try:
        report = check(
            fetch, args.org, included=args.included, warn_at=args.warn_at, month=args.month
        )
    except CouldNotMeasure as exc:
        if args.json:
            print(json.dumps({"org": args.org, "status": "could-not-measure", "error": str(exc)}))
        else:
            print(f"could not measure: {exc}")
        return 2
    print(json.dumps(report.to_json(), indent=2) if args.json else render(report))
    return 1 if report.high else 0
