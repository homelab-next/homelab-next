# SPDX-License-Identifier: Apache-2.0
"""A loopback stand-in for the part of the DFIR-IRIS 2.4.29 API the ``cases`` adapter uses.

Shapes and quirks are recorded from a live 2.4.29 instance (2026-11-22), with fictional data:
the severities' ids are not in severity order (Medium is 1, Low is 4); a missing alert or case is
HTTP 400 with ``status: error``, not 404; an alert's escalation makes the alert Escalated and links
a case that starts in state Open; closing sets state Closed and a close date, reopening state Open;
the case's closing note is NOT writable through ``/manage/cases/update``; a note needs a
``directory_id``; the alert filter's tag match is a substring match; every call needs the bearer
key (401 otherwise).

Recorded on 2026-12-29, for export and import: ``/alerts/add`` with an ``alert_id`` sets that
number, or changes the alert that has it, and does not move the counter, so a later add can fail on
a taken number (the counter moves all the same); a case's number cannot be set; the product has one
case from the start, which cannot be removed; a note's title has at most 155 characters; closing a case closes its alerts and reopening makes
them Merged; an update of a case's name takes every "#N - " of its own number out of it; a case's
alerts come 10 to a page unless more are asked for; alerts are ordered by their source event time,
and those that share one come in another order at each request.  ``requests`` records each request's path (and ``method`` for a POST) for a test.
"""

from __future__ import annotations

import copy
import itertools
import threading
from datetime import UTC, datetime
from typing import Any

from ._loopback import LoopbackAPI

#: the user the token belongs to
ME = 7
TOKEN = "fake-api-key-for-the-stand-in"
SEVERITIES = {"Medium": 1, "Unspecified": 2, "Informational": 3, "Low": 4, "High": 5, "Critical": 6}
ALERT_STATUS = {
    "Unspecified": 1, "New": 2, "Assigned": 3, "In progress": 4, "Pending": 5, "Closed": 6,
    "Merged": 7, "Escalated": 8,
}  # fmt: skip
CASE_STATES = {
    "Unspecified": 1, "In progress": 2, "Open": 3, "Containment": 4, "Eradication": 5,
    "Recovery": 6, "Post-Incident": 7, "Reporting": 8, "Closed": 9,
}  # fmt: skip
#: the request's name of a field -> the stand-in's
_STORED = {"alert_status_id": "_status", "alert_severity_id": "_severity"}


class _Error(Exception):
    def __init__(self, status: int, message: str):
        self.status, self.message = status, message


def _ok(data: Any, message: str = "") -> tuple[int, dict]:
    return 200, {"status": "success", "message": message, "data": data}


class FakeIris(LoopbackAPI):
    def __init__(self) -> None:
        super().__init__()
        self._alerts: dict[int, dict] = {}
        self._cases: dict[int, dict] = {}
        self._dirs: dict[int, dict] = {}
        self._notes: dict[int, dict] = {}
        self._ids = {k: itertools.count(1) for k in ("alert", "case", "dir", "note")}
        self._links: list[tuple[int, int]] = []  # (case, alert)
        self._lock = threading.Lock()
        self._asked = itertools.count()
        self._new_case("Initial Demo", state=None)

    def answer(self, path: str, query: dict[str, str], headers: Any) -> tuple[int, Any]:
        return self._serve("GET", path, query, headers, None)

    def answer_post(
        self, path: str, query: dict[str, str], headers: Any, body: Any
    ) -> tuple[int, Any]:
        return self._serve("POST", path, query, headers, body)

    def _serve(self, method: str, path: str, q: dict, headers: Any, body: Any) -> tuple[int, Any]:
        if headers.get("Authorization") != f"Bearer {TOKEN}":
            return 401, {"status": "error", "message": "Unauthorized", "data": []}
        with self._lock:
            try:
                return self._route(method, path, q, body)
            except _Error as exc:
                return exc.status, {"status": "error", "message": exc.message, "data": []}

    # -- the API -----------------------------------------------------------------------------

    @staticmethod
    def _by_id(table: dict[int, dict], raw: str, what: str) -> dict:
        try:
            return table[int(raw)]
        except (KeyError, ValueError):
            raise _Error(400, f"{what} not found") from None

    @staticmethod
    def _noted(alert: dict, action: str, user: int = ME) -> None:
        """The product's own history of an object: a time, the user and what they did."""
        entry = {"user": f"user-{user}", "user_id": user, "action": action}
        alert["modification_history"][f"{len(alert['modification_history'])}.0"] = entry

    def _alert_view(self, a: dict) -> dict:
        view = copy.deepcopy(a)
        sid = view.pop("_status")
        view["status"] = {"status_id": sid, "status_name": _name(ALERT_STATUS, sid)}
        sev = view.pop("_severity")
        view["severity"] = {"severity_id": sev, "severity_name": _name(SEVERITIES, sev)}
        view["cases"] = [c for c, alert in self._links if alert == a["alert_id"]]
        view.setdefault("iocs", [])
        view.setdefault("assets", [])
        return view

    def _case_view(self, c: dict) -> dict:
        return {
            "case_id": c["case_id"],
            "case_name": c["case_name"],
            "state_id": c["state_id"],
            "state_name": None if c["state_id"] is None else _name(CASE_STATES, c["state_id"]),
            "close_date": c["close_date"],
            "closing_note": None,
        }

    def _route(self, method: str, path: str, q: dict, body: Any) -> tuple[int, dict]:
        parts = [p for p in path.split("/") if p]
        if method == "GET" and path == "/manage/severities/list":
            return _ok([{"severity_id": i, "severity_name": n} for n, i in SEVERITIES.items()])
        if method == "GET" and path == "/manage/alert-status/list":
            return _ok([{"status_id": i, "status_name": n} for n, i in ALERT_STATUS.items()])
        if method == "GET" and path == "/manage/case-states/list":
            return _ok([{"state_id": i, "state_name": n} for n, i in CASE_STATES.items()])
        if method == "GET" and path == "/user/whoami":
            return _ok({"user_id": ME, "user_login": "svc-test"})
        if method == "POST" and path == "/alerts/add":
            return self._add_alert(body or {})
        if method == "GET" and path == "/alerts/filter":
            rows = list(self._alerts.values())
            if "alert_tags" in q:
                rows = [a for a in rows if q["alert_tags"] in (a["alert_tags"] or "")]
            if "alert_status_id" in q:
                rows = [a for a in rows if str(a["_status"]) == q["alert_status_id"]]
            if "alert_customer_id" in q:
                rows = [a for a in rows if str(a["alert_customer_id"]) == q["alert_customer_id"]]
            if "alert_source" in q:  # the product's filter is a substring match
                rows = [a for a in rows if q["alert_source"].lower() in a["alert_source"].lower()]
            if "case_id" in q:
                linked = {a for c, a in self._links if str(c) == q["case_id"]}
                rows = [a for a in rows if a["alert_id"] in linked]
            per, page = int(q.get("per_page", 10)), int(q.get("page", 1))
            if rows:  # alerts of one time: in another order each time
                turn = next(self._asked) % len(rows)
                rows = rows[turn:] + rows[:turn]
            rows.sort(key=_event_time, reverse=q.get("sort") != "asc")
            chunk = rows[(page - 1) * per : page * per]
            more = page * per < len(rows)
            views = [self._alert_view(a) for a in chunk]
            if "fields" in q:
                views = [{k: v[k] for k in q["fields"].split(",")} for v in views]
            return _ok({
                "total": len(rows), "alerts": views,
                "current_page": page, "next_page": page + 1 if more else None,
            })  # fmt: skip
        if len(parts) == 2 and parts[0] == "alerts" and method == "GET":
            return _ok(self._alert_view(self._by_id(self._alerts, parts[1], "Alert")))
        if len(parts) == 3 and parts[:2] == ["alerts", "update"] and method == "POST":
            a = self._by_id(self._alerts, parts[2], "Alert")
            for key, value in (body or {}).items():
                a[_STORED.get(key, key)] = value
            if a["alert_owner_id"] is None:  # the product gives it to whoever updates it
                a["alert_owner_id"] = ME
            self._noted(a, "updated alert")
            return _ok(self._alert_view(a))
        if len(parts) == 3 and parts[:2] == ["alerts", "escalate"] and method == "POST":
            a = self._by_id(self._alerts, parts[2], "Alert")
            c = self._new_case(" " + ((body or {}).get("case_title") or a["alert_title"]))
            self._links.append((c["case_id"], a["alert_id"]))
            a["_status"] = ALERT_STATUS["Escalated"]
            return _ok(self._case_view(c))
        if len(parts) == 3 and parts[:2] in (["alerts", "merge"], ["alerts", "unmerge"]):
            a = self._by_id(self._alerts, parts[2], "Alert")
            case = self._by_id(self._cases, str((body or {}).get("target_case_id")), "Case")
            link = (case["case_id"], a["alert_id"])
            if parts[1] == "unmerge":
                self._links.remove(link)
            else:
                if link not in self._links:
                    self._links.append(link)
                a["_status"] = ALERT_STATUS["Merged"]
            return _ok(self._case_view(case))
        if len(parts) == 3 and parts[:2] == ["alerts", "delete"] and method == "POST":
            a = self._by_id(self._alerts, parts[2], "Alert")
            del self._alerts[a["alert_id"]]
            self._links = [x for x in self._links if x[1] != a["alert_id"]]
            return _ok({"alert_id": a["alert_id"]})
        if method == "GET" and path == "/manage/cases/filter":
            per, page = int(q.get("per_page", 10)), int(q.get("page", 1))
            rows = [self._case_view(self._cases[n]) for n in sorted(self._cases)]
            for row in rows:  # the list calls the name differently
                row["name"] = row.pop("case_name")
            return _ok({
                "total": len(rows), "cases": rows[(page - 1) * per : page * per],
                "current_page": page, "next_page": page + 1 if page * per < len(rows) else None,
            })  # fmt: skip
        if method == "POST" and path == "/manage/cases/add":
            b = body or {}
            short = min(len(b.get("case_name") or ""), len(b.get("case_description") or "")) < 2
            if short or "case_id" in b or "case_soc_id" not in b or not b.get("case_customer"):
                raise _Error(400, "Error creating case - check server logs")
            return _ok(self._case_view(self._new_case(b["case_name"])), "Case created")
        if len(parts) == 3 and parts[:2] == ["manage", "cases"] and method == "GET":
            return _ok(self._case_view(self._by_id(self._cases, parts[2], f"Case ID {parts[2]}")))
        if len(parts) == 4 and parts[:2] == ["manage", "cases"] and method == "POST":
            c = self._by_id(self._cases, parts[3], f"Case ID {parts[3]}")
            if parts[2] == "close":
                self._close(c)
            elif parts[2] == "reopen":
                self._reopen(c, CASE_STATES["Open"])
            elif parts[2] == "delete":
                if c["case_id"] == 1:
                    raise _Error(400, "Cannot delete a primary case to keep consistency")
                del self._cases[c["case_id"]]
                self._links = [x for x in self._links if x[0] != c["case_id"]]
            elif parts[2] == "update":
                self._update_case(c, body or {})
            else:
                raise _Error(404, "Resource not found")
            return _ok(self._case_view(c) if c["case_id"] in self._cases else [], "updated")
        if method == "GET" and len(parts) >= 3 and parts[0] == "case" and parts[-1] == "list":
            self._by_id(self._cases, q.get("cid", ""), "Case ID")
            rows = {"ioc": "ioc", "assets": "assets", "tasks": "tasks", "evidences": "evidences",
                    "timeline": "timeline"}[parts[1]]  # fmt: skip
            return _ok({rows: [], "state": {}})
        if path.startswith("/case/notes/"):
            return self._notes_route(method, parts, q, body)
        raise _Error(404, "Resource not found")

    # -- what the product does to a record ------------------------------------------------------

    def _add_alert(self, b: dict) -> tuple[int, dict]:
        n = b.get("alert_id")
        if n is not None and n in self._alerts:  # the product changes the alert that has it
            a = self._alerts[n]
            for key, value in b.items():
                a[_STORED.get(key, key)] = value
            return _ok(self._alert_view(a))
        if n is None:
            n = next(self._ids["alert"])
            if n in self._alerts:
                raise _Error(400, 'duplicate key value violates unique constraint "alerts_pkey"')
        if b.get("alert_title") is None or not b.get("alert_customer_id"):
            raise _Error(400, "Data error")
        self._alerts[n] = {
            "alert_id": n, "alert_title": b["alert_title"], "alert_description": b.get("alert_description"),
            "alert_source": b.get("alert_source"), "alert_source_ref": b.get("alert_source_ref"),
            "alert_tags": b.get("alert_tags", ""), "alert_context": b.get("alert_context"),
            "alert_note": b.get("alert_note"), "_status": b["alert_status_id"],
            "_severity": b["alert_severity_id"],
            "alert_creation_time": datetime.now(UTC).replace(tzinfo=None).isoformat(),
            "alert_customer_id": b["alert_customer_id"], "alert_owner_id": None, "comments": [],
            "modification_history": {},
        }  # fmt: skip
        self._noted(self._alerts[n], "Alert created")
        return _ok(self._alert_view(self._alerts[n]))

    def _new_case(self, title: str, state: int | None = CASE_STATES["Open"]) -> dict:
        n = next(self._ids["case"])
        self._cases[n] = {
            "case_id": n, "case_name": f"#{n} - {title}", "state_id": state, "close_date": None,
        }  # fmt: skip
        return self._cases[n]

    def _set_alerts(self, case: dict, status: str) -> None:
        for c, a in self._links:
            if c == case["case_id"]:
                self._alerts[a]["_status"] = ALERT_STATUS[status]

    def _close(self, c: dict) -> None:
        c["state_id"], c["close_date"] = CASE_STATES["Closed"], "2026-11-22"
        self._set_alerts(c, "Closed")

    def _reopen(self, c: dict, state: int | None) -> None:
        c["state_id"], c["close_date"] = state, None
        self._set_alerts(c, "Merged")

    def _update_case(self, c: dict, body: dict) -> None:
        if "case_name" in body:
            own = f"#{c['case_id']} - "
            c["case_name"] = own + body["case_name"].replace(own, "")
        if "state_id" in body and body["state_id"] != c["state_id"]:
            if body["state_id"] == CASE_STATES["Closed"]:
                self._close(c)
            elif c["state_id"] == CASE_STATES["Closed"]:
                self._reopen(c, body["state_id"])
            else:
                c["state_id"] = body["state_id"]

    def _notes_route(self, method: str, parts: list[str], q: dict, body: Any) -> tuple[int, dict]:
        cid = self._by_id(self._cases, q.get("cid", ""), "Case ID")["case_id"]
        if parts[2:] == ["directories", "filter"] and method == "GET":
            out = []
            for d in self._dirs.values():
                if d["case_id"] != cid:
                    continue
                notes = [n for n in self._notes.values() if n["directory_id"] == d["id"]]
                out.append({
                    "id": d["id"], "name": d["name"], "note_count": len(notes),
                    "subdirectories": [], "notes": [{"id": n["note_id"], "title": n["note_title"]} for n in notes],
                })  # fmt: skip
            return _ok(out)
        if parts[2:] == ["directories", "add"] and method == "POST":
            n = next(self._ids["dir"])
            self._dirs[n] = {
                "id": n,
                "name": (body or {}).get("name"),
                "parent_id": None,
                "case_id": cid,
            }
            return _ok(self._dirs[n], "Directory added")
        if parts[2:] == ["add"] and method == "POST":
            b = body or {}
            if b.get("directory_id") is None or "note_title" not in b:
                raise _Error(400, "Data error")
            if len(b["note_title"]) > 155:  # its own error then cannot be written out
                raise _Error(500, "Internal Server Error")
            n = next(self._ids["note"])
            self._notes[n] = {
                "note_id": n, "note_title": b["note_title"], "note_content": b.get("note_content", ""),
                "directory_id": b["directory_id"], "note_case_id": cid,
            }  # fmt: skip
            return _ok(self._notes[n], f"Note ID {n} created")
        if len(parts) == 3 and method == "GET":
            return _ok(self._by_id(self._notes, parts[2], "Note ID"))
        if len(parts) == 4 and parts[2] == "delete" and method == "POST":
            del self._notes[self._by_id(self._notes, parts[3], "Note ID")["note_id"]]
            return _ok([], "Note deleted")
        raise _Error(404, "Resource not found")


def _event_time(alert: dict) -> str:
    """The product fills the event time in when the request has none."""
    return alert.get("alert_source_event_time") or alert["alert_creation_time"]


def _name(table: dict[str, int], ident: int) -> str:
    return next(n for n, i in table.items() if i == ident)
