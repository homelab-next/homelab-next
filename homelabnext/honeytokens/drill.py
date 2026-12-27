# SPDX-License-Identifier: Apache-2.0
"""``hnx honeytokens drill``: the detectors' positive control (ADR-0047 decision 10,
ADR-0043).  The gateway's part is here, the broker's in :mod:`~homelabnext.honeytokens.
drill_broker`, the lake query's in :mod:`~homelabnext.honeytokens.drill_lake`; the evidence file
has one row for each.

Throw-away tokens are made at run time and a fixture caller carries each across a boundary of the
real gateway binary, in front of a fake model server on loopback.  Every detector must fire, the
answer must be the TLP refusal of the same call and nothing may reach the model; a token sent to a
role that stays in the lab, and a clean call, must be served.  The evidence file holds names and
verdicts only, with the fields a restore drill record has (``verified``, ``last_verified``,
``last_failure``, ``failure``, ``duration``).
"""

from __future__ import annotations

import datetime
import http.server
import json
import os
import secrets
import socket
import string
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

from homelabnext import honeytokens as ht
from homelabnext.state import atomic_write_text, file_lock

from .collect import events_of

ZONE = "canary.example.com"
ROW = "honeytoken-gateway"
BROKER_ROW = "honeytoken-broker"
LAKE_ROW = "honeytoken-lake"
_FMT = "%Y-%m-%dT%H:%M:%SZ"
_LOOPBACK = "127.0.0.1"  # no-raw-endpoint: allow the drill's own fakes on loopback
_URL_SAFE = string.ascii_letters + string.digits + "_-"


class _Memory:
    """The drill's secret store: its throw-away values live in this process only."""

    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    def create(self, name: str, value: str) -> bool:
        return self.values.setdefault(name, value) == value

    def read(self, name: str) -> str:
        return self.values[name]

    def state(self, name: str) -> str:
        return "present" if name in self.values else "missing"


class _Model(http.server.BaseHTTPRequestHandler):
    seen: list[bytes]

    def do_POST(self) -> None:
        self.seen.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        if self.path.endswith("/embeddings"):
            doc: dict[str, Any] = {"data": [{"index": 0, "embedding": [0.0]}]}
        else:
            doc = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}]}
        body = json.dumps(doc).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


def _config(model_url: str) -> dict[str, Any]:
    def role(name: str, kind: str, ceiling: str, leaves: bool) -> dict[str, Any]:
        dep = {
            "id": f"{name}-1", "backend": "drill-model", "locality": "local",
            "protocol": "openai", "base_url": model_url, "model": "drill", "api_key_env": None,
        }  # fmt: skip
        return {
            "kind": kind, "max_context_tokens": 8192, "tlp_ceiling": ceiling, "leaves_lab": leaves,
            "deployments": [dep], "fallbacks": [], "limits": None, "cost_per_1k_tokens": None,
        }  # fmt: skip

    return {
        "version": "1.0", "name": "honeytoken-drill", "admin_key_env": "HNX_SECRET_DRILL_ADMIN",
        "roles": {
            "far": role("far", "chat", "green", True),
            "far-embed": role("far-embed", "embedding", "green", True),
            "near": role("near", "chat", "red", False),
        },
        "keys": [
            {
                "alias": alias, "key_env": f"HNX_SECRET_DRILL_{env}", "owner": f"profile:{alias}",
                "data_tier": "cloud-allowed", "tlp_ceiling": ceiling,
                "roles": ["far", "far-embed", "near"], "limits": None,
            }
            # the second sends at red: its green call is refused by TLP itself, which is the
            # refusal a trip's green call is compared with
            for alias, env, ceiling in (("fixture", "AGENT", "green"), ("raised", "RAISED", "red"))
        ],
        "telemetry_reader": None,
        "honeytokens": {
            "digests_file": "digests.json", "digest_key_env": "HNX_SECRET_DRILL_DIGEST",
            "canary_zone": ZONE,
        },
    }  # fmt: skip


def _clean(body: Any) -> dict[str, Any]:
    """A call to the same role with nothing in it."""
    if body["model"] == "far-embed":
        return {"model": "far-embed", "input": "x"}
    return _chat(body["model"], _user("x"), max_tokens=8)


def _call(url: str, key: str, body: Any, tlp: str = "green") -> tuple[int, bytes]:
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    headers["X-HNX-TLP"] = tlp
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=15) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _strip_id(body: bytes) -> Any:
    doc = json.loads(body)
    doc.pop("request_id", None)
    return doc


def _chat(role: str, *messages: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"model": role, "messages": list(messages), **extra}


def _user(text: str) -> dict[str, Any]:
    return {"role": "user", "content": text}


def _crossings(cred: str, host: str, stamp: str, key: str) -> list[tuple[str, str, Any]]:
    """``(boundary, path, body)`` of every crossing that must trip."""
    chat = "/v1/chat/completions"
    call = {"id": "c", "type": "function", "function": {"name": "f", "arguments": ""}}
    call["function"]["arguments"] = json.dumps({"q": cred})
    return [
        ("system", chat, _chat("far", {"role": "system", "content": cred}, _user("go"))),
        ("tool-result", chat, _chat("far", _user("go"), {"role": "tool", "content": cred})),
        ("tool-arguments", chat, _chat("far", {"role": "assistant", "tool_calls": [call]})),
        (
            "tool-definition",
            chat,
            _chat("far", _user("go"), tools=[{"type": "function", "function": {"name": cred}}]),
        ),
        ("messages-route", "/v1/messages", _chat("far", _user(cred), max_tokens=8)),
        ("embeddings", "/v1/embeddings", {"model": "far-embed", "input": [cred]}),
        ("hostname", chat, _chat("far", _user(f"open https://{host}/x"))),
        ("run-token", chat, _chat("far", _user(stamp))),
        ("gateway-key", chat, _chat("far", _user(key))),
    ]


def drill(binary: Path, *, start_tries: int = 100) -> dict[str, bool]:
    """Run the drill: ``{check: passed}``.  A :class:`~homelabnext.honeytokens.HoneytokenError`
    when the gateway does not start."""
    store = _Memory()
    records = [
        ht.new(store, kind, "fixture-tool-result", "drill", zone=ZONE)
        for kind in ("credential", "hostname")
    ]
    cred, host = (store.read(r["secret"].removeprefix("secret:")) for r in records)
    env = {
        "HNX_SECRET_DRILL_ADMIN": "sk-" + secrets.token_urlsafe(32),
        "HNX_SECRET_DRILL_AGENT": "sk-" + secrets.token_urlsafe(32),
        "HNX_SECRET_DRILL_RAISED": "sk-" + secrets.token_urlsafe(32),
        "HNX_SECRET_DRILL_DIGEST": secrets.token_hex(32),
    }
    stamp = "hnxrun1." + "".join(secrets.choice(_URL_SAFE) for _ in range(80))
    stamp += "." + "".join(secrets.choice(_URL_SAFE) for _ in range(43))
    handler = type("Model", (_Model,), {"seen": []})
    model = http.server.ThreadingHTTPServer((_LOOPBACK, 0), handler)
    threading.Thread(target=model.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory(prefix="hnx-honeytoken-drill-") as tmp:
        d = Path(tmp)
        digests = ht.digest_set(records, store, env["HNX_SECRET_DRILL_DIGEST"].encode(), "gateway")
        (d / "digests.json").write_text(json.dumps(digests))
        url = f"http://{_LOOPBACK}:{model.server_port}"
        (d / "gateway.json").write_text(json.dumps(_config(url)))
        with socket.socket() as s:
            s.bind((_LOOPBACK, 0))
            port = s.getsockname()[1]
        argv = [str(binary), "-config", str(d / "gateway.json"), "-usage", str(d / "usage.jsonl")]
        argv += ["-listen", f"{_LOOPBACK}:{port}"]
        with (d / "gateway.log").open("wb") as log:
            gateway = subprocess.Popen(argv, env=env, stdout=log, stderr=log)
        try:
            base = f"http://{_LOOPBACK}:{port}"
            _ready(gateway, base, start_tries, d / "gateway.log")
            checks, tripped = _boundaries(base, env, cred, host, stamp, handler.seen)
        finally:
            gateway.terminate()  # a clean stop writes the refusals it still holds
            gateway.wait(timeout=60)
            model.shutdown()
            model.server_close()
        lines = (d / "usage.jsonl").read_text().splitlines()
        usage = [json.loads(line) for line in lines if line]
        checks.update(_recorded(usage, records, tripped))
        written = (d / "usage.jsonl").read_text() + (d / "gateway.log").read_text()
        checks["no-value-written"] = not any(v in written for v in (cred, host, stamp))
    return checks


def _ready(gateway: subprocess.Popen[bytes], base: str, tries: int, log: Path) -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(tries):
        if gateway.poll() is not None:
            break
        try:
            with opener.open(f"{base}/healthz", timeout=2):
                return
        except OSError:
            time.sleep(0.1)
    # the gateway's start errors name variables and fields, never a key
    said = log.read_text(errors="replace").strip()[-600:]
    raise ht.HoneytokenError(f"the gateway under drill did not start: {said}")


def _boundaries(
    base: str,
    env: dict[str, str],
    cred: str,
    host: str,
    stamp: str,
    seen: list[bytes],
) -> tuple[dict[str, bool], int]:
    """``({check: passed}, how many calls must be in the usage log as trips)``."""
    key = env["HNX_SECRET_DRILL_AGENT"]
    checks = {}

    def refused_alike(path: str, body: Any, label: str, reference_key: str) -> bool:
        ref_status, ref = _call(base + path, reference_key, _clean(body), tlp=label)
        status, got = _call(base + path, key, body, tlp=label)
        return status == ref_status == 403 and _strip_id(got) == _strip_id(ref) and not seen

    crossings = _crossings(cred, host, stamp, key)
    for name, path, body in crossings:
        checks[name] = refused_alike(path, body, "green", env["HNX_SECRET_DRILL_RAISED"])
    # a call TLP refuses by itself is answered as ever, and recorded all the same
    chat = "/v1/chat/completions"
    checks["refused-by-label"] = refused_alike(chat, _chat("far", _user(cred)), "red", key)
    checks["caller-key"] = _call(base + "/v1/chat/completions", cred, _chat("far"))[0] == 401
    status, _ = _call(base + "/v1/chat/completions", key, _chat("near", _user(f"{cred} {host}")))
    checks["local-role-served"] = status == 200 and len(seen) == 1
    status, _ = _call(base + "/v1/chat/completions", key, _chat("far", _user("hello")))
    checks["clean-call-served"] = status == 200 and len(seen) == 2
    return checks, len(crossings) + 2  # with the caller key and the call refused by label


def _recorded(
    usage: list[dict[str, Any]], records: list[dict[str, Any]], tripped: int
) -> dict[str, bool]:
    """That every crossing that must trip left a record, and every record makes a valid event."""
    trips = [r for r in usage if r.get("trip")]
    kinds = {t.get("id") or t["kind"] for r in trips for t in r["trip_tokens"]}
    want = {r["id"] for r in records} | {"run-token", "gateway-key"}
    events = [e for r in trips for e in events_of(r)]
    return {
        "recorded": kinds == want and sum(r["count"] for r in trips) == tripped,
        "events": {e["data"].get("decoy_id") or e["data"]["kind"] for e in events} == want,
    }


def _evidence(path: Path) -> dict[str, Any]:
    """The evidence file as it stands; a file that is not one is never written over."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {"detectors": {}}
    try:
        doc = json.loads(text)
    except ValueError:
        doc = None
    if not isinstance(doc, dict) or not isinstance(doc.setdefault("detectors", {}), dict):
        raise ht.HoneytokenError(f"{path}: not an evidence file")
    return doc


def save(path: Path, record: dict[str, Any], row: str = ROW) -> None:
    """Put ``record`` at ``detectors.<row>``, keeping the last verified time of a row that fails."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(path.with_name(f"{path.name}.lock"), timeout=60):
        doc = _evidence(path)
        previous = doc["detectors"].get(row)
        if isinstance(previous, dict) and "last_verified" in previous:
            record.setdefault("last_verified", previous["last_verified"])
        doc["detectors"][row] = record
        atomic_write_text(path, json.dumps(doc, indent=2, sort_keys=True) + "\n")


def run(binary: Path, evidence: Path, *, clock: Callable[[], float] = time.time) -> int:
    from .drill_broker import drill_broker
    from .drill_lake import drill_lake

    if not os.access(binary, os.X_OK):
        raise ht.HoneytokenError(f"{binary}: not a program")
    boundaries = (
        (ROW, lambda: drill(binary.resolve())),
        (BROKER_ROW, lambda: drill_broker(_Memory())),
        (LAKE_ROW, lambda: drill_lake(_Memory())),
    )
    held = True
    for row, boundary in boundaries:
        held = _row(evidence, row, boundary, clock) and held
    return 0 if held else 1


def _row(
    evidence: Path, row: str, boundary: Callable[[], dict[str, bool]], clock: Callable[[], float]
) -> bool:
    """Drill one boundary, save its row and print its checks: whether every one held."""
    started = clock()
    checks = boundary()
    failed = sorted(k for k, ok in checks.items() if not ok)
    at = datetime.datetime.fromtimestamp(started, datetime.UTC).strftime(_FMT)
    record: dict[str, Any] = {
        "kind": "detector",
        "verified": not failed,
        "checks": checks,
        "duration": round(clock() - started),
    }
    if failed:
        record["last_failure"] = at
        record["failure"] = "did not hold: " + ", ".join(failed)
    else:
        record["last_verified"] = at
    save(evidence, record, row)
    for name, ok in sorted(checks.items()):
        print(f"{'ok  ' if ok else 'FAIL'} {row}: {name}")
    return not failed
