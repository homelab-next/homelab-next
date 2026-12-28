# SPDX-License-Identifier: Apache-2.0
"""Load the endpoint-forensics role's two host scripts by path (they are files a role installs, not
package modules), and build the catalog and the stand-in server the script tests share."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import yaml

from tests.modules.endpoint_forensics_module import MID, SERVER

FILES = SERVER / "files"
CATALOG = FILES / "baseline-artifacts.yml"
CYCLE = FILES / f"hnx_{MID}.py"
CHECK = FILES / f"hnx_{MID}_check.py"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


#: sources the server's definition has and the catalogue does not list
EXTRA_SOURCES = {"Linux.Sys.Crontab": ["CronScripts", "Uploaded"]}


def catalog_doc() -> dict:
    return yaml.safe_load(CATALOG.read_text())


class FakeServer:
    """A stand-in for ``docker compose exec ... query``: the script hands it the
    command line, it answers from tables. ``calls`` keeps every VQL the script sent.

    As the real 0.77.1 server does: ``hunt_rows`` is keyed by ``Artifact`` or ``Artifact/Source``
    and answered to that name only (``source=`` gives no row and no error); a failed query is
    reported only in the log (``-v``), with exit 0. ``broken`` maps a piece of a query to the
    message logged for it; ``says`` overrides the row count the flows report. As on the real
    server, one query of an artifact with several sources names them all and counts them
    together; ``states`` are the other clients' flows (one finished client holds the rows)."""

    def __init__(self, clients=(), definitions=None, hunt_rows=None, fail=False):
        self.clients = list(clients)
        self.definitions = definitions
        self.hunt_rows = hunt_rows or {}
        self.fail = fail
        self.calls: list[str] = []
        self.hunts = 0
        self.listed: dict[str, dict] = {}
        self.broken: dict[str, str] = {}
        self.says: dict[str, int] = {}
        self.states: list[str] = []

    def __call__(self, argv):
        vql = argv[argv.index("query") + 1]
        self.calls.append(vql)
        if self.fail:
            return 1, "", "boom"

        def table(rows, *said):
            log = "".join(f"[INFO] 2026-01-01T00:00:00Z {x} \n" for x in said)
            return 0, "".join(json.dumps(r) + "\n" for r in rows), log if "-v" in argv else ""

        for piece, message in self.broken.items():
            if piece in vql:
                return table([], message)
        if "FROM clients()" in vql:
            return table(self.clients)
        if "FROM artifact_definitions" in vql:
            rows = self.definitions
            if rows is None:
                rows = [{"name": n, "required_permissions": [], "implied_permissions": []}
                        for n in catalog_names()]  # fmt: skip
            return table(rows)
        if "hunt(description" in vql:
            self.hunts += 1
            hunt_id = f"H.TEST{self.hunts}"
            names = re.findall(r"'([^']*)'", vql.split("artifacts=[", 1)[1])
            sources = {a["name"]: a.get("sources") or [] for a in catalog_doc()["artifacts"]}
            self.listed[hunt_id] = {
                "hunt_id": hunt_id,
                "hunt_description": re.search(r"description='([^']*)'", vql).group(1),
                "create_time": self.hunts * 1_000_000,
                "artifacts": names,
                "artifact_sources": [
                    f"{n}/{s}" if s else n
                    for n in names
                    for s in (sources.get(n) or [""]) + EXTRA_SOURCES.get(n, [])
                ],
            }
            return table([{"r": {"HuntId": hunt_id}}])
        if "FROM hunts(" in vql:
            wanted = re.search(r"hunt_id='([^']*)'", vql)
            return table([r for k, r in self.listed.items() if not wanted or k == wanted.group(1)])
        if "FROM hunt_flows(" in vql:
            counts = {k: len(v) for k, v in self.hunt_rows.items() if v} | self.says
            queries: dict[str, list[str]] = {}
            for k in counts:
                queries.setdefault(k.split("/")[0], []).append(k)
            stats = [
                {"names_with_response": ks, "result_rows": sum(counts[k] for k in ks)}
                for ks in queries.values()
            ]
            flows = [
                {"ClientId": "C.1", "state": "FINISHED", "names": list(counts), "stats": stats}
            ]
            flows += [{"ClientId": f"C.x{i}", "state": s} for i, s in enumerate(self.states)]
            return table(flows if counts or self.states else [])
        if "FROM hunt_results" in vql:
            if "source=" in vql:
                return table([])
            name = re.search(r"artifact='([^']*)'", vql).group(1)
            hunt = self.listed.get(re.search(r"hunt_id='([^']*)'", vql).group(1), {})
            if hunt.get("artifact_sources") and name not in hunt["artifact_sources"]:
                return table([], f"hunt_results: artifact {name} not available in hunt.")
            return table(self.hunt_rows.get(name, []))
        return table([])


def catalog_names() -> list[str]:
    return [a["name"] for a in catalog_doc()["artifacts"]]
