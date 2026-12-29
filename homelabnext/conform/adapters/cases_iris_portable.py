# SPDX-License-Identifier: Apache-2.0
"""Export and import of the ``cases`` adapter on DFIR-IRIS 2.4.29 (ADR-0040 decision 6; feature
``portable``, off unless the target sets ``portable``).  Its own file, so that the adapter a
machine without the ``homelabnext`` package runs does not import it.

The format is ``jsonl``, the fake's: ``alerts.jsonl`` and ``cases.jsonl`` (one record a line, as
the contract shows it) and ``meta.json`` (``id_counter``, ``dedup``: key to the newest alert that
has it, and only where there is something to say ``older_keys``: alert to key, for the other
alerts of a key, and ``not_moved``: counts).

**Ids come back as the product's own numbers**, so nothing reads differently after an import.

* An alert's number can be set: ``/alerts/add`` takes ``alert_id`` (and *changes* the alert that
  already has it, so it is sent only for a number nothing holds).  The product's counter does not
  notice, so before the first such alert the adapter makes and removes alerts until the counter is
  past the highest number of the export; a later alert cannot collide.
* A case's number cannot be set.  The adapter makes and removes cases until the counter gives the
  wanted one.  A store that has already given that number out, and no longer holds the case, cannot
  take it back: the import is refused and nothing is changed.  Import into a fresh instance.

Not moved: evidence files, IOCs, assets, tasks, the timeline, comments, note directories other
than the adapter's two, users and owners, customers (every imported record is the target's
``customer_id``), tags, an alert's event details and description (``annotate``), case
descriptions, severity and SOC id, creation and close times, older resolutions of a reopened case.
``meta.json`` counts what of it the product lists (``not_moved``).

**An import removes what the export does not hold** (alerts, cases, notes of a case it holds), and
an alert or case that another one's number points at counts as removed.  On a store that is not
``disposable`` that is refused before the first change unless ``allow_removal`` is set.  The
product's first case cannot be removed, so an export must hold it (every export of this adapter
does).  It is not atomic: one that stops is finished by running it again.

**The key** needs no administrator: an account whose group has the permissions ``standard_user``,
``alerts_read``, ``alerts_write`` and ``alerts_delete``, with full access to every case (the group
follows new ones) and every customer whose alerts are to move.
"""

from __future__ import annotations

import dataclasses
import json
import re
import urllib.parse
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from conformance.protocols.cases import SEVERITIES, Alert, Case, CasesError
from homelabnext.modules.importcheck import ImportRefused, Limits, build_manifest

from ._portable import (
    canonical_json,
    empty_dest,
    parsed,
    read_export,
    refuse_empty,
    refuse_removal,
)
from .cases_iris import _NAME_PREFIX, NOTE_DIR, NOTE_TITLE_MAX, RESOLUTION_DIR, IrisCases

__all__ = ["PortableIrisCases"]

_EXPORT_LIMITS = Limits(max_files=3, max_bytes=1 << 28, max_file_bytes=1 << 27)
_MAX_ANSWER = 1 << 28
#: a number is reached by making and removing records up to it
_MAX_NUMBER = 1_000_000
_NUMBER = re.compile(r"[1-9][0-9]{0,6}")
#: the source and title of a record that only moves the product's counter
_PLACEHOLDER = "hnx-import placeholder"
_FIRST_CASE = "1"
_ALERT_FIELDS = tuple(f.name for f in dataclasses.fields(Alert))
_CASE_FIELDS = tuple(f.name for f in dataclasses.fields(Case))
_PARTS = (  # (what meta.json counts, the product's list, the name of the rows in it)
    ("case_iocs", "/case/ioc/list", "ioc"),
    ("case_assets", "/case/assets/list", "assets"),
    ("case_tasks", "/case/tasks/list", "tasks"),
    ("case_evidence", "/case/evidences/list", "evidences"),
    ("case_events", "/case/timeline/events/list", "timeline"),
)


@dataclasses.dataclass
class _Wanted:
    alerts: dict[str, dict[str, Any]]
    cases: dict[str, dict[str, Any]]
    keys: dict[str, str]  # alert id -> dedup key


def _status_of(state: str | None) -> str:
    return {"In progress": "in_progress", "Closed": "closed"}.get(state or "", "open")


def _check_alert(a: Mapping[str, Any]) -> None:
    """An alert the product can hold and give back unchanged, or ValueError."""
    ok = (
        set(a) == set(_ALERT_FIELDS)
        and _NUMBER.fullmatch(a["id"])
        and int(a["id"]) <= _MAX_NUMBER
        and isinstance(a["source"], str)
        and isinstance(a["title"], str)
        and a["source"] != _PLACEHOLDER
        and a["severity"] in SEVERITIES
        and a["status"] in ("new", "promoted", "dismissed")
        and type(a["count"]) is int
        and (a["case_id"] is None or isinstance(a["case_id"], str))
        and (a["reason"] is None or (a["status"] == "dismissed" and isinstance(a["reason"], str)))
        # an alert with a case reads as promoted
        and (a["status"] != "dismissed" or a["case_id"] is None)
    )
    if not ok:
        raise ValueError("not an alert of this contract")


def _check_case(c: Mapping[str, Any]) -> None:
    """A case the product can hold and give back unchanged, or ValueError."""
    state = c["extra"]["state"]
    ok = (
        set(c) == set(_CASE_FIELDS)
        and set(c["extra"]) == {"state"}
        and _NUMBER.fullmatch(c["id"])
        and int(c["id"]) <= _MAX_NUMBER
        and isinstance(c["title"], str)
        and c["title"] == c["title"].strip()
        # the product takes its own "#N - " out of a title it is given
        and f"#{c['id']} - " not in c["title"]
        and c["title"] != _PLACEHOLDER
        and (state is None or isinstance(state, str))
        and c["status"] == _status_of(state)
        and (c["resolution"] is None or (c["status"] == "closed" and c["resolution"]))
        and all(len(n) == 2 and all(isinstance(x, str) for x in n) for n in c["notes"])
        and all(len(title) <= NOTE_TITLE_MAX for title, _ in c["notes"])
        and all(isinstance(x, str) for x in c["alert_ids"])
    )
    if not ok:
        raise ValueError("not a case of this contract")


class PortableIrisCases(IrisCases):
    """The adapter with export and import (see the module docstring)."""

    features = frozenset({"portable"})
    slot = "cases"
    export_formats: tuple[str, ...] = ("jsonl",)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("max_bytes", _MAX_ANSWER)  # every alert is read in one answer
        super().__init__(*args, **kwargs)

    # -- reading -----------------------------------------------------------------------------

    def _pages(self, path: str, rows: str, **query: Any) -> list[dict]:
        out: list[dict] = []
        page = 1
        while True:
            q = urllib.parse.urlencode({**query, "page": page})
            data = self._ok("GET", f"{path}?{q}") or {}
            out.extend(data.get(rows, []))
            if not data.get("next_page"):
                return out
            page = int(data["next_page"])

    def _alert_docs(self) -> dict[str, dict]:
        """Every alert, placeholders too.  One page: the product orders pages by the event time,
        which alerts share, so a second page could repeat one and leave another out."""
        rows = self._pages("/alerts/filter", "alerts", per_page=_MAX_NUMBER, sort="asc")
        return {str(d["alert_id"]): d for d in rows}

    def _case_titles(self) -> dict[str, str]:
        rows = self._pages(
            "/manage/cases/filter", "cases", per_page=100, order_by="case_id", sort_dir="asc"
        )
        # this list calls it "name", a case on its own "case_name"
        return {str(r["case_id"]): _NAME_PREFIX.sub("", str(r["name"])).strip() for r in rows}

    def _snapshot(self) -> tuple[dict[str, dict], dict[str, dict], dict[str, str]]:
        """``(alerts, cases, keys)`` in the export's shape, without placeholders."""
        alerts: dict[str, dict] = {}
        keys: dict[str, str] = {}
        for ident, doc in self._alert_docs().items():
            if doc.get("alert_source") == _PLACEHOLDER:
                continue
            alerts[ident] = dataclasses.asdict(self._alert(doc))
            if doc.get("alert_source_ref"):
                keys[ident] = str(doc["alert_source_ref"])
        cases = {
            ident: self._case_doc(ident)
            for ident, title in self._case_titles().items()
            if title != _PLACEHOLDER
        }
        return alerts, cases, keys

    def _case_doc(self, ident: str) -> dict[str, Any]:
        # through JSON: the export's lists, not the contract's tuples
        return json.loads(json.dumps(dataclasses.asdict(self.get_case(ident))))

    def _not_moved(self, cases: Mapping[str, Any]) -> dict[str, int]:
        counts: dict[str, int] = {}

        def add(what: str, n: int) -> None:
            if n:
                counts[what] = counts.get(what, 0) + n

        for doc in self._alert_docs().values():
            add("alert_iocs", len(doc.get("iocs") or []))
            add("alert_assets", len(doc.get("assets") or []))
            add("alert_comments", len(doc.get("comments") or []))
            extra = set(doc.get("alert_context") or {}) - {"hnx_count", "hnx_reason"}
            add("alerts_with_details", int(bool(extra)))
        for ident in cases:
            for d in self._directories(int(ident)):
                if d.get("name") not in (NOTE_DIR, RESOLUTION_DIR):
                    add("other_notes", len(d.get("notes", [])))
            for what, path, rows in _PARTS:
                data = self._ok("GET", f"{path}?cid={ident}") or {}
                add(what, len(data.get(rows) or []))
        return counts

    def export(self, dest: Path, fmt: str) -> dict[str, Any]:
        dest = empty_dest(self, dest, fmt)
        alerts, cases, keys = self._snapshot()
        refuse_empty(self, bool(alerts or cases), "alert or case", CasesError)
        for check, held, what in ((_check_alert, alerts, "alert"), (_check_case, cases, "case")):
            for ident, doc in held.items():
                try:
                    check(doc)
                except (ValueError, TypeError, KeyError):
                    raise CasesError(
                        f"export: {what} {ident} is not one an import could restore (its number, "
                        "title, state or notes)"
                    ) from None
        dedup: dict[str, str] = {}
        for ident in sorted(keys, key=int):
            dedup[keys[ident]] = ident  # the newest alert of a key
        older = {i: k for i, k in keys.items() if dedup[k] != i}
        meta: dict[str, Any] = {
            "id_counter": max(map(int, [*alerts, *cases]), default=0),
            "dedup": dedup,
        }
        if older:
            meta["older_keys"] = older
        if left := self._not_moved(cases):
            meta["not_moved"] = left
        for name, held in (("alerts", alerts), ("cases", cases)):
            (dest / f"{name}.jsonl").write_bytes(
                b"".join(canonical_json(held[i]) for i in sorted(held))
            )
        (dest / "meta.json").write_bytes(canonical_json(meta))
        return build_manifest(dest, self.slot, fmt, _EXPORT_LIMITS)

    # -- import: what is wanted --------------------------------------------------------------

    @staticmethod
    def _parse(staged: Mapping[str, bytes]) -> _Wanted:
        def records(name: str, check: Any) -> dict[str, dict[str, Any]]:
            out: dict[str, dict[str, Any]] = {}
            for line in staged[name].decode("utf-8").split("\n"):
                if not line:
                    continue
                doc = json.loads(line)
                check(doc)
                if doc["id"] in out:
                    raise ValueError("two records have one id")
                out[doc["id"]] = doc
            return out

        alerts = records("alerts.jsonl", _check_alert)
        cases = records("cases.jsonl", _check_case)
        meta = json.loads(staged["meta.json"].decode("utf-8"))
        keys = dict(meta.get("older_keys", {}))
        for key, ident in meta["dedup"].items():
            keys[ident] = key
        for case in cases.values():
            for a in case["alert_ids"]:
                if a not in alerts or alerts[a]["case_id"] is None:
                    raise ValueError("a case names an alert that does not name a case")
        for ident, alert in alerts.items():
            case_id = alert["case_id"]
            if case_id is not None and (
                case_id not in cases or ident not in cases[case_id]["alert_ids"]
            ):
                raise ValueError("an alert names a case that does not name it")
        if not set(keys) <= set(alerts) or not all(isinstance(k, str) and k for k in keys.values()):
            raise ValueError("a dedup key belongs to no alert")
        return _Wanted(alerts, cases, keys)

    def _lost(
        self,
        wanted: _Wanted,
        alerts: Mapping[str, dict],
        cases: Mapping[str, dict],
        keys: Mapping[str, str],
    ) -> list[str]:
        """What the store holds and would no longer hold after the import.  A number is not an
        identity: another alert or case under a wanted number would be overwritten."""
        lost = []
        for ident, held in alerts.items():
            new = wanted.alerts.get(ident)
            if new is None or (held["source"], held["title"], keys.get(ident)) != (
                new["source"],
                new["title"],
                wanted.keys.get(ident),
            ):
                lost.append(f"alert {ident}")
        for ident, held in cases.items():
            new = wanted.cases.get(ident)
            if new is None or held["title"] != new["title"]:
                lost.append(f"case {ident}")
            elif held["notes"] != new["notes"][: len(held["notes"])] or (
                held["resolution"] not in (None, new["resolution"])
            ):
                lost.append(f"notes of case {ident}")
        return lost

    # -- import: the writes ------------------------------------------------------------------

    def _new_case(self, title: str) -> int:
        body = {
            "case_name": title,
            "case_description": title,
            "case_soc_id": "",
            "case_customer": self._customer,
        }
        return int(self._ok("POST", "/manage/cases/add", body)["case_id"])

    def _delete_case(self, n: int) -> None:
        self._ok("POST", f"/manage/cases/delete/{n}")

    def _make_cases(self, missing: list[int], highest_held: int) -> None:
        """An empty case under each missing number.  The first one tells whether the product still
        has these numbers to give, before anything else is changed."""
        refusal = (
            "the product has already given out case number {} and cannot give it again; nothing "
            "was changed; import into a fresh instance"
        )
        if missing and missing[0] < highest_held:
            raise ImportRefused([refusal.format(missing[0])])
        for wanted in missing:
            while (made := self._new_case(_PLACEHOLDER)) != wanted:
                self._delete_case(made)
                if made > wanted:
                    raise ImportRefused([refusal.format(wanted)])

    def _move_alert_counter(self, past: int) -> None:
        """Make and remove alerts until the product's counter has reached ``past``, so no alert it
        makes later takes a number the import sets."""
        body = {
            "alert_title": _PLACEHOLDER,
            "alert_source": _PLACEHOLDER,
            "alert_severity_id": self._severity_id("low"),
            "alert_status_id": self._alert_status_id("New"),
            "alert_customer_id": self._customer,
        }
        for _ in range(past + 1):
            status, doc = self._call("POST", "/alerts/add", body)
            if status == 200 and isinstance(doc, dict) and doc.get("status") == "success":
                made = int(doc["data"]["alert_id"])
                self._ok("POST", f"/alerts/delete/{made}")
                if made >= past:
                    return
            elif "duplicate key" not in str(doc and doc.get("message")):
                # a number already taken is used up all the same; anything else is a fault
                raise CasesError(f"POST /alerts/add: HTTP {status}")
        raise CasesError("import: the product's alert numbers did not move; run it again")

    def _alert_body(self, alert: Mapping[str, Any], key: str | None, held: Any) -> dict:
        ctx = dict((held or {}).get("alert_context") or {})
        ctx["hnx_count"] = alert["count"]
        ctx.pop("hnx_reason", None)
        if alert["reason"] is not None:
            ctx["hnx_reason"] = alert["reason"]
        body = {
            "alert_title": alert["title"],
            "alert_source": alert["source"],
            "alert_severity_id": self._severity_id(alert["severity"]),
            "alert_source_ref": key or "",
            "alert_tags": self._tag(key) if key else "",
            "alert_context": ctx,
        }
        if alert["reason"] is not None:
            body["alert_note"] = f"Dismissed: {alert['reason']}"[:2000]
        return body

    def _write_alerts(self, wanted: _Wanted) -> None:
        """Everything about an alert but its status and its case."""
        held = self._alert_docs()
        if missing := set(wanted.alerts) - set(held):
            self._move_alert_counter(max(map(int, wanted.alerts)))
        for ident, alert in sorted(wanted.alerts.items(), key=lambda kv: int(kv[0])):
            key, doc = wanted.keys.get(ident), held.get(ident)
            if ident in missing:
                body = {
                    **self._alert_body(alert, key, None),
                    "alert_id": int(ident),
                    "alert_description": alert["title"],
                    "alert_status_id": self._alert_status_id("New"),
                    "alert_customer_id": self._customer,
                }
                self._ok("POST", "/alerts/add", body)
                continue
            view = dataclasses.asdict(self._alert(doc))
            same = all(view[f] == alert[f] for f in ("source", "title", "severity", "count"))
            reason = (doc.get("alert_context") or {}).get("hnx_reason")
            tag = self._tag(key) if key else None
            if not (
                same
                and (doc.get("alert_source_ref") or None) == key
                and (tag is None or tag in str(doc.get("alert_tags")).split(","))
                and reason == alert["reason"]
            ):
                body = self._alert_body(alert, key, doc)
                self._ok("POST", f"/alerts/update/{int(ident)}", body)

    def _delete_note(self, n: int, note: int) -> None:
        self._ok("POST", f"/case/notes/delete/{note}?cid={n}")

    def _put_note(self, n: int, directory: str, title: str, text: str) -> None:
        body = {
            "note_title": title,
            "note_content": text,
            "directory_id": self._directory_id(n, directory),
        }
        self._ok("POST", f"/case/notes/add?cid={n}", body)

    def _write_notes(self, n: int, case: Mapping[str, Any]) -> None:
        held = self._notes(n, NOTE_DIR)
        have = [[title, text] for _, title, text in held]
        if have != case["notes"][: len(have)]:
            for note, _, _ in held:
                self._delete_note(n, note)
            have = []
        for title, text in case["notes"][len(have) :]:
            self._put_note(n, NOTE_DIR, title, text)
        if case["status"] != "closed":
            return  # no resolution is shown
        last = self._notes(n, RESOLUTION_DIR)
        if case["resolution"] is None:
            for note, _, _ in last:
                self._delete_note(n, note)
        elif not last or last[-1][2] != case["resolution"]:
            self._put_note(n, RESOLUTION_DIR, "resolution", case["resolution"])

    def _write_case(self, ident: str, case: Mapping[str, Any]) -> None:
        """Title, notes, links and state of a case that exists."""
        n = int(ident)
        held = self._case_doc(ident)
        if held["title"] != case["title"]:
            body = {"case_name": f"#{n} - {case['title']}"}
            self._ok("POST", f"/manage/cases/update/{n}", body)
        self._write_notes(n, case)
        nothing = {"iocs_import_list": [], "assets_import_list": []}
        for a in sorted(set(held["alert_ids"]) - set(case["alert_ids"]), key=int):
            self._ok("POST", f"/alerts/unmerge/{int(a)}", {"target_case_id": n})
        for a in sorted(set(case["alert_ids"]) - set(held["alert_ids"]), key=int):
            body = {**nothing, "target_case_id": n, "note": "", "import_as_event": False}
            self._ok("POST", f"/alerts/merge/{int(a)}", body)
        state = case["extra"]["state"]
        if held["extra"]["state"] == state and held["status"] == case["status"]:
            return
        if case["status"] == "closed":
            self._ok("POST", f"/manage/cases/close/{n}")
            return
        if held["status"] == "closed":
            self._ok("POST", f"/manage/cases/reopen/{n}")
        state_id = None if state is None else self._state_id(state)
        self._ok("POST", f"/manage/cases/update/{n}", {"state_id": state_id})

    def _write_statuses(self, wanted: _Wanted) -> None:
        """Last: closing and reopening a case change the status of its alerts.  A closed case's
        alerts read as promoted already; in a case that is not closed, an alert the link left
        Merged is put back to Escalated."""
        for ident, doc in self._alert_docs().items():
            alert = wanted.alerts.get(ident)
            if alert is None:
                continue
            case = wanted.cases.get(alert["case_id"] or "")
            merged = (doc.get("status") or {}).get("status_name") == "Merged"
            put_back = merged and case is not None and case["status"] != "closed"
            if self._alert(doc).status == alert["status"] and not (
                put_back and alert["status"] == "promoted"
            ):
                continue
            name = {"new": "New", "promoted": "Escalated", "dismissed": "Closed"}[alert["status"]]
            body = {"alert_status_id": self._alert_status_id(name)}
            self._ok("POST", f"/alerts/update/{int(ident)}", body)

    def import_(self, src: Path, manifest: Mapping[str, Any], limits: Limits | None = None) -> int:
        staged = read_export(self, src, manifest, _EXPORT_LIMITS.tighten(limits))
        if set(staged) != {"alerts.jsonl", "cases.jsonl", "meta.json"}:
            raise ImportRefused(["a cases export is alerts.jsonl, cases.jsonl and meta.json"])
        wanted = parsed("alerts and cases", lambda: self._parse(staged))
        self._replace(wanted)
        return len(manifest["files"])

    def _replace(self, wanted: _Wanted) -> None:
        alerts, cases, keys = self._snapshot()
        titles = self._case_titles()
        # every refusal comes before the first write (the case numbers': in _make_cases)
        states = {c["extra"]["state"] for c in wanted.cases.values()} - {None}
        if unknown := {s for s in states if s not in self._case_states()}:
            raise ImportRefused(
                [f"the product has no case state named {sorted(unknown)[0][:40]!r}"]
            )
        if _FIRST_CASE in titles and _FIRST_CASE not in wanted.cases:
            raise ImportRefused(["the export has no case 1, and the product cannot remove its own"])
        refuse_removal(self, self._lost(wanted, alerts, cases, keys))

        missing = sorted(int(i) for i in set(wanted.cases) - set(titles))
        highest = max((int(i) for i, t in titles.items() if t != _PLACEHOLDER), default=0)
        self._make_cases(missing, highest)
        for ident in set(self._alert_docs()) - set(wanted.alerts):
            self._ok("POST", f"/alerts/delete/{int(ident)}")
        for ident in set(self._case_titles()) - set(wanted.cases):
            self._delete_case(int(ident))
        self._write_alerts(wanted)
        for ident, case in sorted(wanted.cases.items(), key=lambda kv: int(kv[0])):
            self._write_case(ident, case)
        self._write_statuses(wanted)

        alerts, cases, keys = self._snapshot()
        if (alerts, cases, keys) != (wanted.alerts, wanted.cases, wanted.keys):
            different = [
                *(f"alert {i}" for i in {*alerts, *wanted.alerts}
                  if alerts.get(i) != wanted.alerts.get(i) or keys.get(i) != wanted.keys.get(i)),
                *(f"case {i}" for i in {*cases, *wanted.cases}
                  if cases.get(i) != wanted.cases.get(i)),
            ]  # fmt: skip
            raise CasesError(
                f"import: the store does not read as the export yet ({sorted(different)[0]}); run "
                "it again, and if it stays so, the product holds something of it differently"
            )

    def _case_states(self) -> dict[str, int]:
        return self._lookup("cst", "/manage/case-states/list", "state_id", "state_name")
