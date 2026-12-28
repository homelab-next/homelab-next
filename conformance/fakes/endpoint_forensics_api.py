# SPDX-License-Identifier: Apache-2.0
"""A stand-in for the forensics server behind the slot's module, for the suite's and the adapter's
tests.

The module's **own program** runs (found by the slot it fills, loaded from the checkout), with its
own catalogue: only the server is replaced.  :class:`StandInServer` answers the queries the program
sends through ``docker compose exec``.  Its values are synthetic.  The shape of the rows and of
the program's log (nothing without ``-v``; errors logged at INFO with exit 0) follows what the
real 0.77.1 image did on 2026-12-28; the text is retyped, not a recording.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import re
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

from homelabnext.conform.adapters.endpoint_forensics import ProgramEndpointForensics

__all__ = ["RecordedEndpointForensics", "StandInServer"]

_LOG = "[INFO] 2026-01-01T00:00:00Z "

_ROOT = Path(__file__).resolve().parents[2]
_SLOT = "endpoint-forensics"


def _server_files() -> tuple[Path, str]:
    for manifest in sorted((_ROOT / "modules").glob("*/module.yml")):
        slots = yaml.safe_load(manifest.read_text()).get("provides", {}).get("slots", {})
        if _SLOT in slots:
            mid = manifest.parent.name
            return manifest.parent / "roles" / f"{mid}_server" / "files", mid
    raise ValueError(f"no module fills {_SLOT}")


def _load_program() -> tuple[Any, Path]:
    files, mid = _server_files()
    spec = importlib.util.spec_from_file_location("_forensics_stand_in", files / f"hnx_{mid}.py")
    program = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(program)
    return program, files / "baseline-artifacts.yml"


def _arg(query: str, name: str) -> str:
    found = re.search(rf"\b{name}='([^']*)'", query)
    return found.group(1) if found else ""


class StandInServer:
    """Answers the program's command line.  ``queries`` keeps every query that reached it."""

    def __init__(self, sources: dict[str, list[str]] | None = None) -> None:
        self.sources = sources or {}
        self.clients: dict[str, int | None] = {}
        self.hunts: dict[str, dict[str, Any]] = {}
        #: (hunt id, ``Artifact`` or ``Artifact/Source``) to its rows
        self.results: dict[tuple[str, str], list[dict[str, Any]]] = {}
        #: the count the flows report, where it is not the number of rows
        self.says: dict[tuple[str, str], int] = {}
        #: artifacts whose sources one query names, so that they are counted together
        self.merged: set[str] = set()
        self.widened: set[str] = set()
        self.down = False
        self.queries: list[str] = []
        self.started = 0

    def __call__(self, argv: Sequence[str]) -> tuple[int, str, str]:
        query = argv[argv.index("query") + 1]
        self.queries.append(query)
        if self.down:
            return 1, "", "connection refused"
        rows = self._rows(query)
        said = ["Starting query execution. "]
        if "FROM hunt_results(" in query:
            hunt = self.hunts.get(_arg(query, "hunt_id"), {})
            name = _arg(query, "artifact")
            have = hunt.get("artifact_sources", [])
            if hunt and "source=" not in query and name not in have:
                said.append(
                    f"hunt_results: artifact {name} not available in hunt. "
                    f"Available artifacts are {', '.join(have)} "
                )
        said.append(f"Time 0: : Sending response part 0 2 B ({len(rows)} rows). ")
        log = "".join(f"{_LOG}{line}\n" for line in said) if "-v" in argv else ""
        return 0, "".join(json.dumps(r) + "\n" for r in rows), log

    def _listing(self, hunt_id: str) -> dict[str, Any]:
        answered = {
            r.get("ClientId") for (h, _), rows in self.results.items() if h == hunt_id for r in rows
        }
        hunt = self.hunts[hunt_id]
        stats = {**hunt.get("stats", {}), "total_clients_with_results": len(answered)}
        return {**hunt, "stats": stats}

    def _flows(self, hunt_id: str) -> list[dict[str, Any]]:
        counts: dict[str, int] = {n: len(r) for (h, n), r in self.results.items() if h == hunt_id}
        counts |= {n: c for (h, n), c in self.says.items() if h == hunt_id}
        names = sorted(n for n, c in counts.items() if c)
        queries: dict[str, list[str]] = {}
        for n in names:
            artifact = n.split("/")[0]
            queries.setdefault(artifact if artifact in self.merged else n, []).append(n)
        stats = [
            {"names_with_response": q, "result_rows": sum(counts[n] for n in q)}
            for q in queries.values()
        ]
        if not names:
            return []
        return [{"ClientId": "C.0000000000000001", "state": "FINISHED", "names": names,
                 "stats": stats}]  # fmt: skip

    def _rows(self, q: str) -> list[dict[str, Any]]:
        if "FROM clients()" in q:
            return [
                {"client_id": c, "last_seen_at": (t or 0) * 1_000_000}
                for c, t in self.clients.items()
            ]
        if "FROM artifact_definitions" in q:
            return [
                {
                    "name": n,
                    "required_permissions": ["EXECVE"] if n in self.widened else [],
                    "implied_permissions": [],
                }
                for n in re.findall(r"'([^']*)'", q)
            ]
        if "hunt(description=" in q:
            self.started += 1
            hunt_id = f"H.STAND{self.started:04d}"
            names = re.findall(r"'([^']*)'", q.split("artifacts=[", 1)[1])
            self.hunts[hunt_id] = {
                "hunt_id": hunt_id,
                "hunt_description": _arg(q, "description"),
                "state": "RUNNING",
                "artifacts": names,
                "artifact_sources": [
                    f"{n}/{s}" if s else n for n in names for s in self.sources.get(n) or [""]
                ],
                "stats": {"total_clients_scheduled": len(self.clients)},
            }
            return [{"r": {"HuntId": hunt_id}}]
        if "FROM hunts(" in q:
            wanted = _arg(q, "hunt_id")
            return [self._listing(k) for k in self.hunts if not wanted or k == wanted]
        if "FROM hunt_flows(" in q:
            return self._flows(_arg(q, "hunt_id"))
        if "FROM hunt_results(" in q:
            if "source=" in q:  # as the real server: no row and no error
                return []
            key = (_arg(q, "hunt_id"), _arg(q, "artifact"))
            rows = self.results.get(key, [])
            return rows[: int(q.rsplit("LIMIT ", 1)[1])] if " LIMIT " in q else rows
        raise AssertionError("a query the stand-in does not know")


class RecordedEndpointForensics(ProgramEndpointForensics):
    """The adapter on the module's program on a fresh :class:`StandInServer`, with the suite's
    seeding hooks."""

    def __init__(self) -> None:
        self._program, catalogue = _load_program()
        self._tmp = tempfile.TemporaryDirectory(prefix="hnx-forensics-")
        root = Path(self._tmp.name)
        self.server = StandInServer(
            {
                a["name"]: a.get("sources") or []
                for a in yaml.safe_load(catalogue.read_text())["artifacts"]
            }
        )
        self._program.docker_runner = self.server
        self._config = root / "config.json"
        self._settings = {
            "compose_file": str(root / "compose.yml"),
            "service": "server",
            "api_config": "/etc/api.config.yaml",
            "catalog": str(catalogue),
            "state_dir": str(root / "state"),
        }
        self._config.write_text(json.dumps(self._settings))
        super().__init__(str(root / "program"), config=str(self._config), runner=self._run)

    def _run(self, argv: Sequence[str]) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = self._program.main(list(argv[1:]))
        return rc, out.getvalue()

    # -- seeding hooks ---------------------------------------------------------------------
    def client(self, client_id: str, last_seen: int | None) -> None:
        self.server.clients[client_id] = last_seen

    def rows(
        self, hunt_id: str, artifact: str, rows: Sequence[dict[str, Any]], source: str | None = None
    ) -> None:
        if source is None:
            entry = next(a for a in self.catalogue() if a.name == artifact)
            source = entry.sources[0] if entry.sources else ""
        name = f"{artifact}/{source}" if source else artifact
        self.server.results[(hunt_id, name)] = list(rows)

    def merge(self, artifact: str) -> None:
        self.server.merged.add(artifact)

    def finish(self, hunt_id: str) -> None:
        self.server.hunts[hunt_id]["state"] = "STOPPED"

    def forget(self, hunt_id: str) -> None:
        del self.server.hunts[hunt_id]

    def allow(self, per_day: int) -> None:
        self._config.write_text(json.dumps({**self._settings, "api_hunts_per_day": per_day}))

    def widen(self, artifact: str) -> None:
        self.server.widened.add(artifact)

    def down(self) -> None:
        self.server.down = True

    def reached(self) -> int:
        return len(self.server.queries)

    def hunts_started(self) -> int:
        return self.server.started

    def close(self) -> None:
        self._tmp.cleanup()
