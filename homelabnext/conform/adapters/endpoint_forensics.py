# SPDX-License-Identifier: Apache-2.0
"""The ``endpoint-forensics`` contract over the program the slot's module installs on its server
guest (its ``api`` subcommand), which asks the server as the module's own hunt principal.

``make(**config)`` returns a :class:`ProgramEndpointForensics`, a
:class:`conformance.protocols.endpoint_forensics.EndpointForensics`.  It runs where the program
runs, on the server's guest, with the rights the module's hunt cycle already has; it opens no
port, holds no credential and adds no login.

The catalogue gate is the program's, so an artifact outside the catalogue is refused there before
the server is asked.  The normal tests run it against
``conformance/fakes/endpoint_forensics_api.py``, whose replies are made by hand.  The live test
``tests/roles/test_endpoint_forensics_live.py`` ran it against a throw-away server of the module's
image with one client (0.77.1, 2026-12-29); it has not run against a site's server.

Settings: ``program`` (the absolute path of the installed program; no default), ``config`` (its
config file; the program's own default when absent).
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable, Sequence
from typing import Any

from conformance.protocols.endpoint_forensics import (
    HUNT_STATES,
    MAX_CLIENTS,
    Artifact,
    Client,
    EndpointForensicsError,
    Fleet,
    Hunt,
    HuntLost,
    HuntState,
    KeyConflict,
    NotAllowed,
    NotInHunt,
    Page,
    Row,
    TooMany,
    UnknownHunt,
    check_hunt_id,
    check_key,
    check_limit,
    check_page,
    check_source,
)

__all__ = ["ProgramEndpointForensics", "make", "make_recorded"]

_ERRORS = {
    "not-allowed": NotAllowed,
    "unknown-hunt": UnknownHunt,
    "not-in-hunt": NotInHunt,
    "key-conflict": KeyConflict,
    "hunt-lost": HuntLost,
    "too-many": TooMany,
}
#: longer than the program's own limit on one query
_TIMEOUT = 660
_MAX_REPLY = 16 * 1024 * 1024


def _run(argv: Sequence[str]) -> tuple[int, str]:
    try:
        done = subprocess.run(
            list(argv), capture_output=True, text=True, timeout=_TIMEOUT, check=False
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError):
        raise EndpointForensicsError("the program could not be run") from None
    return done.returncode, done.stdout


class ProgramEndpointForensics:
    """``EndpointForensics`` through the installed program."""

    features = frozenset()

    def __init__(
        self,
        program: str,
        *,
        config: str | None = None,
        runner: Callable[[Sequence[str]], tuple[int, str]] = _run,
    ) -> None:
        if not isinstance(program, str) or not program.startswith("/"):
            raise ValueError("program is the absolute path of the installed program")
        self._argv = [program, *(["--config", config] if config else []), "api"]
        self._runner = runner

    def close(self) -> None:  # the harness's teardown; nothing is held
        return None

    def _call(self, *args: str) -> dict[str, Any]:
        rc, out = self._runner([*self._argv, *args])
        if len(out) > _MAX_REPLY:
            raise EndpointForensicsError("the program's reply is too large")
        try:
            doc = json.loads(out)
        except (ValueError, RecursionError):
            raise EndpointForensicsError("the program gave no answer") from None
        if not isinstance(doc, dict) or (rc != 0 and "error" not in doc):
            raise EndpointForensicsError("the program gave no answer")
        if "error" in doc:
            kind = _ERRORS.get(str(doc["error"]), EndpointForensicsError)
            raise kind(f"refused by the program: {str(doc.get('detail', ''))[:300]}")
        return doc

    def clients(self, *, limit: int = MAX_CLIENTS) -> Fleet:
        check_limit(limit, MAX_CLIENTS)
        doc = self._call("clients", f"--limit={limit}")
        try:
            found = tuple(Client(c["client_id"], c["last_seen"]) for c in doc["clients"])
            return Fleet(found, int(doc["total"]), bool(doc["cut"]))
        except (KeyError, TypeError, ValueError):
            raise EndpointForensicsError("a client list of an unknown shape") from None

    def catalogue(self) -> tuple[Artifact, ...]:
        doc = self._call("catalogue")
        try:
            return tuple(
                Artifact(a["name"], a["category"], tuple(a["sources"])) for a in doc["artifacts"]
            )
        except (KeyError, TypeError):
            raise EndpointForensicsError("a catalogue of an unknown shape") from None

    def start_hunt(self, artifacts: Sequence[str], *, key: str) -> Hunt:
        if isinstance(artifacts, str) or not artifacts:
            raise ValueError("artifacts is a non-empty list of names")
        check_key(key)
        named = [f"--artifact={a}" for a in artifacts]
        doc = self._call("hunt-start", f"--key={key}", *named)
        try:
            check_hunt_id(doc["hunt_id"])
            return Hunt(doc["hunt_id"], tuple(doc["artifacts"]), bool(doc["started"]))
        except (KeyError, TypeError, ValueError):
            raise EndpointForensicsError("a started hunt of an unknown shape") from None

    def hunt_state(self, hunt_id: str) -> HuntState:
        check_hunt_id(hunt_id)
        doc = self._call("hunt-state", f"--hunt-id={hunt_id}")
        try:
            if doc["state"] not in HUNT_STATES:
                raise ValueError("state")
            return HuntState(
                doc["hunt_id"],
                doc["state"],
                tuple(doc["artifacts"]),
                doc["scheduled"],
                doc["with_results"],
                doc["with_errors"],
            )
        except (KeyError, TypeError, ValueError):
            raise EndpointForensicsError("a hunt's state of an unknown shape") from None

    def results(
        self, hunt_id: str, artifact: str, *, source: str = "", offset: int = 0, limit: int = 100
    ) -> Page:
        check_hunt_id(hunt_id)
        check_source(source)
        check_page(offset, limit)
        doc = self._call(
            "hunt-results",
            f"--hunt-id={hunt_id}",
            f"--artifact={artifact}",
            f"--source={source}",
            f"--offset={offset}",
            f"--limit={limit}",
        )
        try:
            rows = tuple(Row(r["client_id"], r["source"], r["data"]) for r in doc["rows"])
            if doc["counted"] not in (None, "source", "some"):
                raise ValueError("counted")
            return Page(
                rows,
                doc["offset"],
                doc["next_offset"],
                bool(doc["settled"]),
                bool(doc["cut"]),
                int(doc["too_large"]),
                doc["counted"],
            )
        except (KeyError, TypeError, ValueError):
            raise EndpointForensicsError("a page of results of an unknown shape") from None


def make(
    *, resolver: Any = None, domain: str | None = None, **settings: Any
) -> ProgramEndpointForensics:
    """A :class:`ProgramEndpointForensics` from the settings in the module doc, given as keywords,
    as a target file's ``config`` mapping is (``recorded_fake: true``: on a fresh stand-in server,
    for the target file and the tests).  ``resolver`` and ``domain`` are the harness's: the program
    is local, so no endpoint is looked up."""
    if settings.pop("recorded_fake", False):
        return make_recorded(**settings)
    unknown = sorted(set(settings) - {"program", "config"})
    if unknown:
        raise ValueError(f"endpoint-forensics adapter: unknown setting(s) {', '.join(unknown)}")
    return ProgramEndpointForensics(settings.pop("program", ""), **settings)


def make_recorded(**settings: Any) -> ProgramEndpointForensics:
    """The adapter on a fresh stand-in server (``conformance.fakes.endpoint_forensics_api``), with
    its seeding hooks, removed when the harness closes the subject."""
    try:
        from conformance.fakes.endpoint_forensics_api import RecordedEndpointForensics
    except ImportError as exc:  # checkout-only: conformance/fakes is not in the wheel
        raise ValueError("the recorded endpoint-forensics fake needs a source checkout") from exc
    return RecordedEndpointForensics(**settings)
