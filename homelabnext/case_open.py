# SPDX-License-Identifier: Apache-2.0
"""The broker handler behind ``case.open``: one metrics alert becomes one alert in the case store,
and an alert of a kind the site has listed is closed again when it has stopped firing and nobody
has touched it.

A request has one of two forms.  **An alert** (:func:`open_case`) holds two things, the alert's
reference (``alert:<name>@<instance>``) and a severity.  Nothing else of the alert is taken from it,
because the event that starts such a request can be forged.  The handler asks the metrics service
itself:

* no alert of that name and instance **fires** there: ``refused``, ``not-firing``;
* it fires, but not at that severity: ``refused``, ``severity-mismatch``.

Then it looks in the case store for an alert it made for the same reference.  One that nobody has
closed yet answers ``already-open`` and nothing is written; otherwise it adds one: ``opened``.  An
alert that a person has put into a case (escalated or merged) counts as open only for the same
firing, since the account cannot read cases: see :func:`is_open`.

**The list** (``self_ending`` of the settings, empty unless the site says otherwise) names the
alerts whose silence means that the fault is over.  That is not true of every alert: one that looks
at a time window goes quiet by the clock while the disk or the card is as broken as before.  The
handler cannot tell, so the site does.  An alert that is not on the list is opened at once and stays
for a person, whatever the metrics service says later.

**The follow-up**, ``{"follow_up": true}`` (:func:`follow_up`), is asked for on a schedule and names
no alert.  It closes the alerts this handler made that are on the list and have not fired for
:data:`QUIET_S`, each with the note "stopped firing at TIME, after N minutes", and only while the
case store's own history shows no account but this one: a status, an owner, a note, a tag or a
comment by anybody else, and the alert stays as it is.  It also opens the alerts whose wait is over.

**The wait** (``wait_minutes`` of the settings, 0 unless the site says otherwise) keeps short alerts
of the list out: a request for one is written down and answered ``waiting``, and the first follow-up
after the wait opens it if it still fires.  Only what was asked for is ever opened, so an alert that
is muted or ignored where the requests are made stays out.

What the case store is told is built here: the alert's name, instance and start, and the few labels
of :data:`LABELS`, each only when it is a plain word.  Never a summary or a description: whoever
writes a metric chooses that text.  The same facts also go into the alert's details (:func:`details`),
where a reader finds the machine without taking the title apart.

The answer is one JSON document (for an alert ``status``, ``reason``, ``alert_ref``, ``id``) and exit
0, also for a refusal, so that the caller reads why.  Exit 1: it could not work (settings, no key, the
metrics service or the case store did not answer); nothing is known to have been opened.

The site's settings are one file (:data:`DEFAULT_SETTINGS`); the case store's key is the handler's
one secret, ``CASES_KEY``.  ``python -m homelabnext.case_open count`` (:func:`count`) reads the
metrics service's history only and says how many alerts a site would have got.  Guide:
docs/broker.md, "Opening a case from a metrics alert".
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import re
import sys
import time
from collections.abc import Callable, Collection, Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from conformance.protocols.cases import Alert, CasesError
from homelabnext._http import check_plaintext
from homelabnext._yaml import load_unique
from homelabnext.conform.adapters.cases_iris import IrisCases
from homelabnext.conform.adapters.metrics import MetricsError, MetricsTarget

DEFAULT_SETTINGS = "/etc/hnx-case-open/settings.yml"
#: the source every alert of this handler carries in the case store
SOURCE = "metrics"
_NAME = r"[A-Za-z_:][A-Za-z0-9_:]{0,99}"
#: schemas/events/ops.alert.firing: the reference is the alert's name and its instance label
ALERT_REF = re.compile(rf"alert:({_NAME})(?:@([A-Za-z0-9_.:/-]{{1,100}}))?")
#: the severity label of the metrics service -> the case store's word
SEVERITIES = {"info": "low", "warning": "medium", "critical": "critical"}
#: the labels a person needs to find the thing, in the order they are written
LABELS = ("host", "service", "name", "unit", "container", "mountpoint")
#: the labels that name the thing on the machine, the most exact one first
THINGS = ("container", "unit", "mountpoint", "service", "name")
_PLAIN = re.compile(r"[A-Za-z0-9_.:/@-]{1,80}")
#: the longest title the case store's adapter sends
TITLE_MAX = 250
#: series of one alert written out; the rest are counted
SHOWN = 3
#: seconds for one call
TIMEOUT_S = 10.0
#: an alert has stopped when it has not fired for this long: a short gap is no end.  A site's rule must
#: not coalesce the requests for one alert for longer, or a new firing could be lost
QUIET_S = 900
#: what one follow-up does at most; the rest is for the next one
CLOSES_MAX, OPENS_MAX = 50, 10
#: and the seconds after which it begins no further closing and no further opening: the document allows 90
CLOSE_S, OPEN_S = 35, 55
#: seconds after which a request that waits is given up: its alert neither fires nor can be called over
GIVE_UP_S = 86400
#: the longest wait a site can set, and the most alerts that can wait
WAIT_MAX, WAITING_MAX = 120, 200
#: the alerts that wait; the handler's user must be able to write its directory when a wait is set
WAITING = "/var/lib/hnx-case-open/waiting.json"
_SINCE = re.compile(r", firing since (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)Z\Z")


class CaseOpenError(RuntimeError):
    """The handler cannot work; the message is safe to print."""


def _names(value: Any) -> list[str]:
    if not isinstance(value, list) or not all(
        isinstance(n, str) and re.fullmatch(_NAME, n) for n in value
    ):
        raise CaseOpenError("self_ending is a list of alert names")
    return value


def load_settings(path: str | Path) -> dict[str, Any]:
    """The site's file: ``metrics_url``, ``cases_url``, ``customer_id`` and, when they are needed,
    ``cases_ca_file`` (a private CA), ``self_ending`` and ``wait_minutes``.  An unknown key is
    refused, so a typing mistake is never a silent default."""
    doc = load_unique(Path(path), CaseOpenError)
    need = {"metrics_url", "cases_url", "customer_id"}
    may = {"cases_ca_file", "self_ending", "wait_minutes"}
    if not isinstance(doc, dict) or not need <= set(doc) <= need | may:
        raise CaseOpenError(
            f"the settings file must hold {sorted(need)} and may hold {sorted(may)}"
        )
    if type(doc["customer_id"]) is not int or doc["customer_id"] < 1:
        raise CaseOpenError("customer_id is the number of the case store's customer")
    wait = doc.get("wait_minutes", 0)
    if type(wait) is not int or not 0 <= wait <= WAIT_MAX:
        raise CaseOpenError(f"wait_minutes is a number from 0 to {WAIT_MAX}")
    _names(doc.get("self_ending", []))
    texts = set(doc) - {"customer_id", "self_ending", "wait_minutes"}
    if any(not isinstance(doc[k], str) or not doc[k] for k in texts):
        raise CaseOpenError("the settings file's URLs and paths are texts")
    if not doc["metrics_url"].startswith(("http://", "https://")):
        raise CaseOpenError("metrics_url must be an http(s) URL")
    try:
        check_plaintext(doc["cases_url"], credentials=True, allow_plaintext=False)
    except ValueError:
        raise CaseOpenError("cases_url must be https: the key is never sent in clear") from None
    return doc


def parse_params(doc: Any) -> tuple[str, str, str, str]:
    """(reference, alert name, instance or "", severity label).  The broker has checked the same."""
    if not isinstance(doc, Mapping) or set(doc) != {"alert_ref", "severity"}:
        raise CaseOpenError("the params are alert_ref and severity")
    ref, severity = doc["alert_ref"], doc["severity"]
    match = ALERT_REF.fullmatch(ref) if isinstance(ref, str) else None
    if match is None or not isinstance(severity, str) or severity not in SEVERITIES:
        raise CaseOpenError("alert_ref or severity is not in the allowed form")
    return ref, match[1], match[2] or "", severity


def firing(alerts: list[dict[str, Any]], name: str, instance: str) -> list[dict[str, Any]]:
    """The firing alerts of that name and instance; one name can fire for several series."""
    out = []
    for alert in alerts:
        labels = alert.get("labels") or {}
        if (
            alert.get("state") == "firing"
            and labels.get("alertname") == name
            and labels.get("instance", "") == instance
        ):
            out.append(alert)
    return out


def _iso(at: float) -> str:
    return datetime.fromtimestamp(at, UTC).strftime("%Y-%m-%dT%H:%M:%S")


def _epoch(text: str) -> float | None:
    """Seconds of a time as either service writes it: the case store in UTC and without saying so, the
    metrics service with the offset of its host's time zone."""
    try:
        at = datetime.fromisoformat(text)
    except ValueError:
        return None
    return (at if at.tzinfo else at.replace(tzinfo=UTC)).timestamp()


def describe(name: str, instance: str, alerts: list[dict[str, Any]]) -> tuple[str, str]:
    """(title, the first start among the alerts, in UTC to the second).  The title has at most
    :data:`TITLE_MAX` characters; its ending with the start is never cut."""
    starts = [at for a in alerts if (at := _epoch(str(a.get("activeAt") or ""))) is not None]
    if not starts or len(starts) != len(alerts):
        raise CaseOpenError("the metrics service gave no start time for the alert")
    start = _iso(min(starts))
    since = f", firing since {start}Z"
    seen: list[str] = []
    for alert in alerts:
        labels = alert.get("labels") or {}
        words = " ".join(
            f"{k}={labels[k]}" for k in LABELS if _PLAIN.fullmatch(str(labels.get(k, "")))
        )
        if words and words not in seen:
            seen.append(words)
    detail = "; ".join(sorted(seen)[:SHOWN])
    if len(seen) > SHOWN:
        detail += f"; and {len(seen) - SHOWN} more"
    head = f"{name} on {instance}" if instance else name
    room = TITLE_MAX - len(head) - len(since) - 2
    return head + (f": {detail[:room]}" if detail and room > 0 else "") + since, start


def details(name: str, alerts: list[dict[str, Any]], start: str) -> dict[str, str]:
    """What the case store keeps beside the title, under the keys a security alert has: ``rule`` (the
    alert's name), ``time`` (the start), and ``host`` and ``process`` (the first of :data:`THINGS`)
    when every series of the alert says the same plain word."""

    def common(label: str) -> str:
        words = {str((a.get("labels") or {}).get(label, "")) for a in alerts}
        word = words.pop() if len(words) == 1 else ""
        return word if _PLAIN.fullmatch(word) else ""

    found = {
        "rule": name,
        "time": f"{start}Z",
        "host": common("host"),
        "process": next((w for w in map(common, THINGS) if w), ""),
    }
    return {k: v for k, v in found.items() if v}


def is_open(found: Alert, made_at: str, start: str) -> bool:
    """Whether this alert of the case store still stands for the firing that began at ``start``.

    One nobody has decided about does.  One a person put into a case (escalated or merged) does as
    long as something that fired when it was made still fires: the account cannot read the case, and
    a firing that began after it was made is a new one.  One a person closed does not."""
    if found.status == "new":
        return True
    if found.case_id is None:
        return False
    made = _epoch(made_at)
    if made is None:
        raise CaseOpenError("the case store gave no creation time for the alert")
    return start <= _iso(made)


class Waiting:
    """The alerts somebody asked for whose wait is not over, in one file: ``{reference: [severity,
    first asked at, last asked at]}``.  It is locked only while it is read or written, never during
    a call to a service."""

    def __init__(self, path: str | Path = WAITING):
        self.path = Path(path)

    @contextlib.contextmanager
    def _locked(self) -> Iterator[dict[str, Any]]:
        with open(self.path.with_suffix(".lock"), "a", encoding="ascii") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            before = self.path.read_text("ascii") if self.path.exists() else "{}"
            doc = json.loads(before)
            if not isinstance(doc, dict):
                raise ValueError("not a table")
            yield doc
            after = json.dumps(doc, sort_keys=True)
            if after != before:
                new = self.path.with_suffix(".new")
                new.write_text(after, "ascii")
                os.replace(new, self.path)

    def add(self, ref: str, severity: str, now: float) -> bool:
        """Write the request down (the wait counts from the first one); False: it cannot be done."""
        try:
            with self._locked() as doc:
                if ref not in doc and len(doc) >= WAITING_MAX:
                    return False
                doc[ref] = [severity, doc[ref][1] if ref in doc else int(now), int(now)]
            return True
        except (OSError, ValueError):
            return False

    def all(self) -> dict[str, list[Any]]:
        if not self.path.exists():
            return {}
        with self._locked() as doc:
            return dict(doc)

    def drop(self, ref: str, entry: list[Any]) -> None:
        """Forget the request, unless somebody has asked again since ``entry`` was read."""
        with self._locked() as doc:
            if doc.get(ref) == entry:
                del doc[ref]


def open_case(
    params: Any,
    metrics: MetricsTarget,
    cases: IrisCases,
    *,
    self_ending: Collection[str] = (),
    waiting: Waiting | None = None,
    now: float = 0.0,
) -> dict[str, Any]:
    """The answer to one request for an alert (see the module text).  With ``waiting`` an alert of
    the list is written down there instead of opened; if that cannot be done it is opened at once."""
    ref, name, instance, severity = parse_params(params)

    def answer(status: str, reason: str | None = None, alert_id: str | None = None) -> dict:
        return {"status": status, "reason": reason, "alert_ref": ref, "id": alert_id}

    alerts = firing(metrics.alerts(), name, instance)
    if not alerts:
        return answer("refused", "not-firing")
    alerts = [a for a in alerts if a["labels"].get("severity") == severity]
    if not alerts:
        return answer("refused", "severity-mismatch")
    title, start = describe(name, instance, alerts)
    for found, made_at in cases.find_alerts(ref):
        if is_open(found, made_at, start):
            return answer("already-open", None, found.id)
    if waiting is not None and name in self_ending and waiting.add(ref, severity, now):
        return answer("waiting")
    made = cases.create_alert(SOURCE, title, SEVERITIES[severity], dedup_key=ref)
    if made.count != 1:
        # another request made it between the look and the write: the store counted this one on it
        return answer("already-open", None, made.id)
    try:
        cases.annotate(made.id, details(name, alerts, start))
    except CasesError as exc:  # the alert is there and its title says the same: still an answer
        print(f"case.open: alert {made.id} has no details: {exc}", file=sys.stderr)
    return answer("opened", None, made.id)


#: What reads a machine for the metrics service and says itself whether it could: role
#: hardware_metrics (containers, disks, cards) and the node exporter's reader of units.  When one
#: fails, its measurements vanish and every alert on them stops, while the machine still answers.
#: Its own word can vanish with them (both stand in one file): silence after a day with a word is a
#: failure too.
READERS = (
    'hw_collector_up{{instance="{}"}}',
    'node_scrape_collector_success{{collector="systemd",instance="{}"}}',
)


class Stopped:
    """Which alerts of the list have stopped firing, as far as the metrics service can say.  Every
    doubt means "not"."""

    def __init__(self, metrics: MetricsTarget, self_ending: Collection[str], now: float):
        self.metrics, self.now = metrics, now
        started = _epoch(metrics.started())
        #: after a start the service needs a while until everything that fired before fires again
        self.settled = started is not None and now - started >= QUIET_S
        self.active = self._active()
        health: dict[str, bool] = {}
        for rule in metrics.alert_rules():
            at = _epoch(str(rule.get("lastEvaluation") or ""))
            good = rule.get("health") == "ok" and at is not None and now - at < QUIET_S
            health[rule["name"]] = good and health.get(rule["name"], True)
        self.judged = {name for name in self_ending if health.get(name)}

    def _active(self) -> set[tuple[str, str]]:
        return {
            (a["labels"].get("alertname", ""), a["labels"].get("instance", ""))
            for a in self.metrics.alerts()  # a pending one is not over either
        }

    def last(self, ref: str, since: float) -> float | None:
        """When the alert of this reference fired last, if it has stopped; ``since`` is a time before
        that.  None: it has not, it is not on the list, or nobody can say so."""
        match = ALERT_REF.fullmatch(ref)
        if match is None or not self.settled or match[1] not in self.judged:
            return None
        name, instance = match[1], match[2] or ""
        if (name, instance) in self.active:
            return None
        # both words are in the strict form of ALERT_REF: neither can hold a quote or a backslash.
        # An alert also stops when its machine dies or is no longer watched: that is no end.  One
        # without an instance has no source to ask about, so it is left to a person
        source = f'up{{instance="{instance}"}}'
        up = self.metrics.query(
            f"min_over_time({source}[{QUIET_S}s]) and ({source} offset {QUIET_S}s)"
        )
        if not up or any(float(row["value"][1]) != 1 for row in up):
            return None
        for reader in READERS:
            word = reader.format(instance)
            if self.metrics.query(f"last_over_time({word}[1d]) unless {word}"):
                return None
            read = self.metrics.query(f"min_over_time({word}[{QUIET_S}s])")
            if any(float(row["value"][1]) != 1 for row in read):
                return None
        fired = f'ALERTS{{alertname="{name}",instance="{instance}",alertstate="firing"}}'
        if self.metrics.query(f"count_over_time({fired}[{QUIET_S}s])"):
            return None
        minutes = max(1, int((self.now - since) // 60) + 2)
        found = self.metrics.query(f"max(max_over_time(timestamp({fired})[{minutes}m:30s]))")
        if not found or (name, instance) in self._active():  # it may have begun again meanwhile
            return None
        return float(found[0]["value"][1])


@contextlib.contextmanager
def _go_on(failed: list[Exception]) -> Iterator[None]:
    """What goes wrong with one alert must not keep the others waiting; it is said at the end."""
    try:
        yield
    except (CasesError, MetricsError, CaseOpenError) as exc:
        failed.append(exc)


def _close(cases: IrisCases, stopped: Stopped, alert: Alert, ref: str, made_at: str) -> bool:
    start, made = _SINCE.search(alert.title), _epoch(made_at)
    last = stopped.last(ref, made) if start and made is not None else None
    if start is None or last is None:
        return False
    minutes = max(0, round((last - (_epoch(start[1]) or last)) / 60))
    note = f"stopped firing at {_iso(last)}Z, after {minutes} minute{'' if minutes == 1 else 's'}"
    return cases.close_untouched(alert.id, SOURCE, note)


def _alert_name(ref: str) -> str:
    match = ALERT_REF.fullmatch(ref)
    return match[1] if match else ""


def follow_up(
    metrics: MetricsTarget,
    cases: IrisCases,
    *,
    self_ending: Collection[str],
    wait_minutes: int,
    waiting: Waiting,
    now: float,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Close what is on the list and has stopped, then open what has waited long enough and still
    fires (see the module text).  ``left``: how many untouched alerts stay open; ``waiting``: how
    many requests stay written down.  Two lists name the requests that were never opened:
    ``passed``, the alert stopped during its wait; ``expired``, for a day it neither fired when it
    was looked at nor could be called over."""
    out: dict[str, Any] = {"status": "followed-up", "reason": None}
    out.update(closed=[], left=0, opened=[], waiting=0, passed=[], expired=[])
    began = clock()
    failed: list[Exception] = []
    stopped = Stopped(metrics, self_ending, now)
    if not stopped.settled:
        return {**out, "status": "refused", "reason": "metrics-just-started"}
    for alert, ref, made_at in cases.untouched_alerts(SOURCE):
        out["left"] += 1
        if len(out["closed"]) < CLOSES_MAX and clock() - began < CLOSE_S:
            with _go_on(failed):
                if _close(cases, stopped, alert, ref, made_at):
                    out["closed"].append(alert.id)
                    out["left"] -= 1
    for ref, entry in sorted(waiting.all().items(), key=lambda kv: kv[1][1]):
        out["waiting"] += 1
        severity, asked, _ = entry
        if clock() - began >= OPEN_S:
            continue
        with _go_on(failed):
            if stopped.last(ref, asked) is not None:
                out["passed"].append(ref)
            elif len(out["opened"]) >= OPENS_MAX or (  # one that left the list waits no longer
                _alert_name(ref) in self_ending and now - asked < wait_minutes * 60
            ):
                continue
            else:
                got = open_case({"alert_ref": ref, "severity": severity}, metrics, cases)
                if got["status"] == "opened":
                    out["opened"].append(got["id"])
                elif got["status"] == "refused":  # it does not fire this minute and may again
                    if now - asked < GIVE_UP_S:
                        continue
                    out["expired"].append(ref)
            waiting.drop(ref, entry)
            out["waiting"] -= 1
    if failed:
        raise failed[0]
    return out


def count(
    metrics: MetricsTarget,
    *,
    days: int,
    severity: str,
    self_ending: Collection[str],
    minutes: int,
    now: float,
) -> dict[str, Any]:
    """What the handler would have done in the last ``days`` with this list and a wait of
    ``minutes``, from the metrics service's history.

    ``fired`` is one per name and instance as long as it fires with no gap of :data:`QUIET_S`;
    ``short`` of them fired for less than ``minutes``.  The same two for the alerts on the list.
    ``opened``: all but the short ones on the list, which the wait keeps out.  Of these the
    follow-up closes ``closed_again`` at most, and ``left_for_a_person`` are not on the list.  An
    alert that fired when the time began is not counted.  ``opened`` is the most it can be: a muted
    alert is counted although no request was made for it, and so is one of the list that stopped
    after its wait but before the next follow-up came by."""
    step, chunk = 30, 6 * 3600
    seen: dict[tuple[str, str], set[float]] = {}
    begin = at = now - days * 86400
    expr = f'ALERTS{{alertstate="firing",severity="{severity}"}}'
    while at < now:
        for row in metrics.query_range(expr, at, min(at + chunk, now), step):
            key = (row["metric"].get("alertname", ""), row["metric"].get("instance", ""))
            seen.setdefault(key, set()).update(float(v[0]) for v in row["values"])
        at += chunk + step
    by_alert: dict[str, list[int]] = {}
    still = before = 0
    for (name, _), times in seen.items():
        ordered = sorted(times)
        first = last = ordered[0]
        firings = []
        for t in [*ordered[1:], float("inf")]:
            if t - last >= QUIET_S:
                firings.append((first, last))
                first = t
            last = t
        for first, last in firings:
            if first - begin < QUIET_S:
                before += 1
                continue
            row = by_alert.setdefault(name, [0, 0])
            row[0] += 1
            if now - last < QUIET_S:
                still += 1
            elif last - first < minutes * 60:
                row[1] += 1

    def total(column: int, names: Collection[str]) -> int:
        return sum(row[column] for name, row in by_alert.items() if name in names)

    listed, listed_short = total(0, self_ending), total(1, self_ending)
    fired = total(0, by_alert)
    return {
        "days": days,
        "severity": severity,
        "wait_minutes": minutes,
        "fired": fired,
        "short": total(1, by_alert),
        "on_the_list": listed,
        "on_the_list_short": listed_short,
        "opened": fired - listed_short,
        "closed_again": listed - listed_short,
        "left_for_a_person": fired - listed,
        "still_firing": still,
        "fired_before_and_not_counted": before,
        "by_alert": {
            name: {"fired": n, "short": short, "on_the_list": name in self_ending}
            for name, (n, short) in sorted(by_alert.items(), key=lambda kv: (-kv[1][0], kv[0]))
        },
    }


def count_main(argv: list[str], now: float) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m homelabnext.case_open count",
        description="How many alerts case.open would have opened, from the metrics service's history.",
    )
    ap.add_argument("--settings", metavar="FILE", help="take the rest from the site's settings")
    ap.add_argument("--metrics-url")
    ap.add_argument("--self-ending", metavar="NAME,NAME", help="the list; empty when not given")
    ap.add_argument("--minutes", type=int, choices=range(WAIT_MAX + 1), metavar="N",
                    help="the wait to count with (15 when neither this nor the settings say)")  # fmt: skip
    ap.add_argument("--days", type=int, default=7, choices=range(1, 32), metavar="1..31")
    ap.add_argument("--severity", choices=sorted(SEVERITIES), default="critical")
    args = ap.parse_args(argv)
    try:
        site = load_settings(args.settings) if args.settings else {}
        url = args.metrics_url or site.get("metrics_url")
        if not url:
            ap.error("--metrics-url or --settings is needed")
        got = count(
            MetricsTarget(url, timeout=30.0, max_bytes=32 << 20),
            days=args.days,
            severity=args.severity,
            self_ending=_names(args.self_ending.split(","))
            if args.self_ending
            else site.get("self_ending", []),
            minutes=site.get("wait_minutes", 15) if args.minutes is None else args.minutes,
            now=now,
        )
    except CaseOpenError as exc:
        print(f"case_open count: {exc}", file=sys.stderr)
        return 1
    except MetricsError as exc:
        print(f"case_open count: the metrics service: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(got, indent=1))
    return 0


def main(argv: list[str] | None = None, clock: Callable[[], float] = time.time) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["count"]:
        return count_main(argv[1:], clock())
    try:
        settings = load_settings(os.environ.get("HNX_CASE_OPEN_SETTINGS") or DEFAULT_SETTINGS)
        key = os.environ.get("CASES_KEY", "")
        if not key:
            raise CaseOpenError("the broker did not hand over CASES_KEY")
        metrics = MetricsTarget(settings["metrics_url"], timeout=TIMEOUT_S)
        cases = IrisCases(
            settings["cases_url"],
            token=lambda: key,
            ca_file=settings.get("cases_ca_file"),
            customer_id=settings["customer_id"],
            timeout=TIMEOUT_S,
        )
        params, wait, now = json.load(sys.stdin), settings.get("wait_minutes", 0), clock()
        names = settings.get("self_ending", [])
        waiting = Waiting(os.environ.get("HNX_CASE_OPEN_WAITING") or WAITING)
        if params == {"follow_up": True}:
            result = follow_up(
                metrics, cases, self_ending=names, wait_minutes=wait, waiting=waiting, now=now
            )
        else:
            held = waiting if wait else None
            result = open_case(params, metrics, cases, self_ending=names, waiting=held, now=now)
    except MetricsError as exc:
        print(f"case.open: the metrics service: {exc}", file=sys.stderr)
        return 1
    except CasesError as exc:
        print(f"case.open: the case store: {exc}", file=sys.stderr)
        return 1
    except (CaseOpenError, OSError, ValueError, KeyError) as exc:
        # an unexpected one is named by its class: its text could quote what a service answered
        why = str(exc) if isinstance(exc, CaseOpenError) else type(exc).__name__
        print(f"case.open: {why}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
