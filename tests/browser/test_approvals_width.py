# SPDX-License-Identifier: Apache-2.0
"""The Approvals page's records on a phone (360 and 390 px): one column, nothing to scroll
sideways, targets of 44 px, the drawing's three blocks.  The page is built from invented data."""

from __future__ import annotations

import json
import os
import socket
import subprocess
from email.message import Message
from pathlib import Path

import pytest
from test_maps_browser import _node

from homelabnext.status import build_status, load_views
from homelabnext.status.agents.config import ApprovalsSettings, FrontDoor
from homelabnext.status.approvals import ApprovalsSite

ROOT = Path(__file__).resolve().parents[2]
SMOKE = Path(__file__).with_name("approvals_width.mjs")
LOOPBACK = socket.gethostbyname("localhost")
T0 = 1_800_022_400.0  # 2027-01-15T14:13:20Z
LONG = "a-very-long-name-without-a-blank-" * 5


def _note(slug, kind, who, title, body="", **more):
    return {
        "name": f"2027-01-15-{who}-{slug}.md",
        "type": kind,
        "requester": f"profile:{who}",
        "sha256": "sha256:" + "ab" * 32,
        "tlp": "red",
        "title": title,
        "frontmatter": {"created": "2027-01-15T12:00:00Z", "risk": "low"},
        "body": body,
        **more,
    }


class Records:
    """A relay client with invented records, the drawing's; ``more``: one note has arrived;
    ``long``: one note's text is longer than a card holds, ``changed``: it is another one now."""

    def __init__(self, more: bool = False, long: bool = False, changed: bool = False):
        self.more, self.long, self.changed = more, long, changed

    def waiting_counts(self):
        row = {
            "request_id": "req-0a1b2c3d4e5f6a7b",
            "action": "service.restart",
            "actor": "profile:triage",
            "target": "svc:queue",
            "params": {"grace_s": 30},
            "created": "2027-01-15T14:08:00Z",
            "digest": "sha256:" + "cd" * 32,
            "approved": False,
        }
        return [row], 3

    def audit(self, **_):
        return []

    def records_pending(self, issuer, subject, *, ceiling, name=None):
        notes = self._notes()
        if self.long:
            text = "A step of the plan.\n" * 1500 + "THE-END\n"
            note = _note("long", "proposal", "hunt-lead", "A long plan", text)
            if self.changed and name is not None:
                note["sha256"] = "sha256:" + "12" * 32
            notes = [note]
        if name is not None:
            return [n for n in notes if n.get("name") == name]
        return [{k: v for k, v in n.items() if k not in ("body", "frontmatter")} for n in notes]

    def _notes(self):
        items = [
            {"name": "a.md", "title": t, "approved_at": "2027-01-12T09:00:00Z"}
            for t in ("Rule for unknown remote-control tools", "Rule for new scheduled tasks")
        ]
        arrived = [_note("new", "proposal", "hunt-lead", "Arrived while you read")]
        return [
            *(arrived if self.more else []),
            _note(
                "rare",
                "proposal",
                "hunt-lead",
                "New hunt: sign-ins from a country we never see",
                "Look through 90 days of sign-ins.\nChanges nothing on any machine.",
            ),
            _note(
                "done",
                "completion-request",
                "detection-engineer",
                "Two rules are live, please close their items",
                "Both rules fired.",
                related=items,
            ),
            {
                "type": "proposal",
                "requester": "profile:example-analyst",
                "tlp": "red",
                "sha256": "sha256:" + "ef" * 32,
                "date": "2027-01-15",
                "hidden": True,
            },
        ]

    def records_open(self, issuer, subject, *, ceiling):
        hold = {"who": "sso:operator", "since": "2027-01-15T08:10:00Z", "tlp": "red"}
        return {
            "holds": [
                {
                    **hold,
                    "name": "h1.md",
                    "until": "2027-01-15T18:00:00Z",
                    "title": "t",
                    "reason": "Backup is running",
                    "target": {"kind": "action", "value": "service.restart"},
                },
                {
                    **hold,
                    "name": "h2.md",
                    "title": "t",
                    "reason": LONG,
                    "target": {
                        "kind": "record",
                        "value": "r.md",
                        "title": LONG,
                        "state": "approved",
                    },
                },
            ],
            "recalls": [
                {
                    "name": "c.md",
                    "title": "Practice: a stolen password",
                    "drill": True,
                    "who": "sso:operator",
                    "since": "2027-01-15T13:00:00Z",
                    "acked": ["profile:triage"],
                    "waiting": ["profile:detection-engineer"],
                    "parts": [{"role": "triage", "part": "Collect the first alerts"}],
                },
            ],
            "addressed": ["profile:triage", "profile:detection-engineer"],
            "holdable": {"actions": ["service.restart", LONG], "approved": []},
        }


def page(tmp: Path, query: str = "", out: str = "approvals", **kind) -> Path:
    door = FrontDoor(
        trusted=frozenset({LOOPBACK}),
        header="X-Front-Door",
        secret="-".join(("invented", "front", "door", "value", "for", "a", "picture")),
        identity_header="X-Auth-Request-Preferred-Username",
        groups_header="X-Auth-Request-Groups",
        viewer_groups=frozenset({"staff"}),
        access_log=tmp / "access.jsonl",
    )
    settings = ApprovalsSettings(
        socket=Path("/run/x.sock"), issuer="sso", approver_groups=frozenset({"hub-approvers"})
    )
    site = ApprovalsSite(Records(**kind), settings, door, clock=lambda: T0, key=b"k" * 32)
    headers = Message()
    headers["X-Front-Door"] = door.secret
    headers["X-Auth-Request-Preferred-Username"] = "operator"
    headers["X-Auth-Request-Groups"] = "staff,hub-approvers"
    snap = {"now": "2027-01-15T14:13:20Z", "observations": [], "sources": []}
    views = load_views(ROOT / "examples" / "status" / "views.yml")
    from homelabnext.registry.model import load

    registry = load(ROOT / "examples" / "services.yml")
    doc = build_status(snap, views, registry, [], approvals=True)
    code, _type, body, _headers = site.handle("/approvals", query, doc, LOOPBACK, headers)
    assert code == 200
    path = tmp / f"{out}.html"
    path.write_bytes(body)
    return path


LONG_NOTE = "note=2027-01-15-hunt-lead-long.md"


def cut_pages(tmp: Path) -> dict[str, str]:
    """The pages of a cut card: the list, and what its button loads, as it was and changed."""
    return {
        "CUT": str(page(tmp, out="cut", long=True)),
        "WHOLE": str(page(tmp, LONG_NOTE, out="whole", long=True)),
        "CHANGED": str(page(tmp, LONG_NOTE, out="changed", long=True, changed=True)),
    }


def test_the_records_on_a_phone(tmp_path):
    node, env = _node()
    run = subprocess.run(
        [node, str(SMOKE), str(page(tmp_path)), "360", "390", "1280"],
        env={
            **env,
            **os.environ,
            "NODE_PATH": env["NODE_PATH"],
            "LATER": str(page(tmp_path, out="more", more=True)),
            **cut_pages(tmp_path),
        },
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert run.returncode == 0, run.stderr
    got = json.loads(run.stdout.strip().splitlines()[-1])
    if "skip" in got:
        pytest.skip(got["skip"])
    for width in ("360", "390"):
        m = got[width]
        assert m["folded"] <= int(width) and m["unfolded"] <= int(width), m
        assert m["small"] == [], m["small"]
        assert m["panels"] == ["Notes waiting for your decision", "On hold", "Call everyone in"]
    assert got["1280"]["unfolded"] <= 1280
    # a note that arrives above the form does not move the form under the finger
    before, after, arrived = got["moved"]
    assert arrived and abs(after - before) <= 2, got["moved"]
    # a cut card: dead to approve until all of it is here; a changed text keeps it dead
    for width in ("390", "1280"):
        cut = got["cut"][width]
        assert cut["before"] == {"open": False, "approve": True, "deny": False, "end": False}, cut
        assert cut["after"] == {"open": True, "approve": False, "deny": False, "end": True}, cut
        assert cut["changed"]["approve"] and "changed" in cut["changed"]["said"], cut
        assert cut["refused_deny"] == {"approve": True, "deny": False}, cut
