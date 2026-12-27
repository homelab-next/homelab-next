# SPDX-License-Identifier: Apache-2.0
"""``hnx fleet stop | start | status``: the fleet stop of ADR-0047 decision 11, from the operator's
terminal (docs/orchestration-controller.md, "Fleet stop").

The points come from a YAML file (``--config`` or ``HNX_FLEET_CONFIG``)::

    points:
      controller:
        url: https://orchestrator.example.com
        stop_file: /etc/hnx-fleet-stop/stop       # on that host; this is the default
        token_env: HNX_FLEET_STOP_TOKEN           # or token_file; scope stop (or admin)
        start_token_file: /path/to/admin-token    # or start_token_env; scope admin
        ca_file: /path/to/ca.pem                  # optional
      broker:
        socket: /run/hnx-broker/broker.sock       # run as one of its approval relays
        approver: sso:operator-one                # the manifest approver: issuer:subject
        stop_file: /etc/hnx-fleet-stop/stop

The controller, the gateway and the broker each have a stop.  The gateway's ``token_*`` is its
fleet stop key and its ``start_token_*`` its admin key.  The broker is reached on its socket, so
its line works on the broker's host, as a user the manifest lists in ``approval_relays``;
``approver`` is the person stopping or starting.  What is said of the fleet is what the points
answered: a point that is not listed is named, and nothing is known about it.

Exit codes: 0 every listed point reports what was asked; 1 one does not (or ``--scope all`` with no
gateway listed, the one point with that scope; the controller and the broker are stopped as ever);
2 usage or configuration.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import shlex
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from conformance.protocols.broker import BrokerError
from homelabnext import _yaml
from homelabnext._http import check_plaintext, credential_opener, read_bounded
from homelabnext.broker.client import BrokerClient

__all__ = ["main"]

CONFIG_ENV = "HNX_FLEET_CONFIG"
#: the closing line when all three points are listed and each answered what was asked
_ALL = {
    "stop": "Every point reports stopped. Calls already sent and handlers already running finish "
    "by themselves.",
    "start": "Every point reports running.",
    "status": "Every point answered.",
}
STOP_FILE = "/etc/hnx-fleet-stop/stop"
COVERED = ("controller", "gateway", "broker")
_HEALTH = {"gateway": "/healthz"}  # else /health
#: fleetstop's reasons of a stop its flag has not taken
_UNSTORED = ("the stop could not be stored", "a stop is being stored")
_HTTP_KEYS = frozenset(
    {"url", "stop_file", "ca_file", "token_env", "token_file", "start_token_env",
     "start_token_file"}
)  # fmt: skip
_BROKER_KEYS = frozenset({"socket", "approver", "stop_file"})
_TIMEOUT = 15.0
_LIMIT = 1 << 16


class ConfigError(ValueError):
    pass


class NoFleetStop(ValueError):
    """The gateway's health has no ``fleet_stopped``: an old release, or one not set up for it."""


@dataclass(frozen=True)
class Point:
    name: str
    url: str
    cfg: Mapping[str, str]

    @property
    def where(self) -> str:
        if self.name == "broker":
            return "the broker's host"
        return urllib.parse.urlsplit(self.url).hostname or "?"

    @property
    def stop_file(self) -> str:
        return self.cfg.get("stop_file", STOP_FILE)


def load_points(path: str) -> list[Point]:
    try:
        doc = _yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read {path}: {type(exc).__name__}") from None
    points = doc.get("points") if isinstance(doc, dict) else None
    if not isinstance(points, dict) or set(doc) != {"points"} or not points:
        raise ConfigError(f"{path}: needs exactly one key, points, a mapping")
    out: list[Point] = []
    for name, cfg in points.items():
        if name not in COVERED:
            raise ConfigError(f"{path}: unknown point {name!r}")
        keys = _BROKER_KEYS if name == "broker" else _HTTP_KEYS
        if not isinstance(cfg, dict) or not set(cfg) <= keys:
            raise ConfigError(f"{path}: {name}: the keys are {', '.join(sorted(keys))}")
        if not all(isinstance(v, str) and v for v in cfg.values()):
            raise ConfigError(f"{path}: {name}: every value is a non-empty string")
        if name == "broker":
            if not cfg.get("socket", "").startswith("/"):
                raise ConfigError(f"{path}: broker: socket is an absolute path")
            issuer, sep, subject = cfg.get("approver", ":").rpartition(":")
            bad = not (sep and issuer and subject) or ":" in issuer or "/" in issuer
            if "approver" in cfg and bad:
                raise ConfigError(
                    f"{path}: broker: approver is issuer:subject, the issuer the slug the "
                    "manifest names (no ':' or '/')"
                )
            out.append(Point(name, "", cfg))
            continue
        url = str(cfg.get("url", "")).rstrip("/")
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username:
            raise ConfigError(f"{path}: {name}: url must be http(s)://host[:port], no user")
        out.append(Point(name, url, cfg))
    return out


def _token(point: Point, prefixes: Sequence[str]) -> str:
    """The token of the first configured ``<prefix>token_env`` or ``<prefix>token_file``."""
    for prefix in prefixes:
        env, file = point.cfg.get(f"{prefix}token_env"), point.cfg.get(f"{prefix}token_file")
        if env is None and file is None:
            continue
        if env is not None:
            raw, source = os.environ.get(env, ""), f"environment variable {env}"
        else:
            source = f"file {file}"
            try:
                raw = Path(str(file)).read_text(encoding="ascii")
            except (OSError, UnicodeError) as exc:
                raise ValueError(f"cannot read the token {source}: {type(exc).__name__}") from None
        token = raw.strip()
        # never into a header as it is: http.client's own error would quote it
        if not token or not all("!" <= c <= "~" for c in token):
            raise ValueError(f"the token {source} is empty or has other than printable ASCII")
        return token
    raise ValueError("no token is configured")


def _call(point: Point, method: str, path: str, token: str | None) -> dict[str, Any]:
    """The JSON object of a 200 answer; ValueError says what happened instead."""
    check_plaintext(point.url, credentials=token is not None, allow_plaintext=False)
    req = urllib.request.Request(point.url + path, method=method)
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with credential_opener(point.cfg.get("ca_file")).open(req, timeout=_TIMEOUT) as resp:
            doc = json.loads(read_bounded(resp, _LIMIT))
    except urllib.error.HTTPError as exc:
        exc.close()
        raise ValueError(f"{method} {path} answered {exc.code}") from None
    except (OSError, http.client.HTTPException) as exc:
        reason = getattr(exc, "reason", exc)
        raise ValueError(f"not reached ({type(reason).__name__})") from None
    except ValueError:
        raise ValueError(f"{method} {path}: the answer is not what was expected") from None
    health = point.name == "gateway" and path == _HEALTH["gateway"]
    if health and isinstance(doc, dict) and "fleet_stopped" not in doc:
        raise NoFleetStop("this gateway has no fleet stop (its /healthz has no fleet_stopped)")
    if not isinstance(doc, dict) or not isinstance(doc.get("fleet_stopped"), bool):
        raise ValueError(f"{method} {path}: the answer has no fleet_stopped")
    return doc


def _clean(value: Any) -> str:
    return "".join(c for c in str(value) if c.isprintable())[:80]


def _held(doc: Mapping[str, Any]) -> list[tuple[str, str]]:
    rows = doc.get("held_by")
    return [
        (_clean(h.get("switch")), _clean(h.get("reason")))
        for h in (rows if isinstance(rows, list) else [])
        if isinstance(h, dict)
    ]


def _describe(doc: Mapping[str, Any]) -> str:
    if not doc["fleet_stopped"]:
        return "running"
    held = ", ".join(f"{s}: {r}" for s, r in _held(doc))
    scope = f", scope {_clean(doc['scope'])}" if doc.get("scope") else ""
    return (f"stopped ({held})" if held else "stopped") + scope


def _broker(point: Point, op: str) -> dict[str, Any]:
    """The broker's answer to ``op`` (``health``, ``fleet-stop``, ``fleet-start``) on its socket;
    ValueError says what happened instead."""
    client = BrokerClient(point.cfg["socket"], timeout_s=_TIMEOUT)
    fields = {}
    if op != "health":
        issuer, _, subject = point.cfg.get("approver", "").partition(":")
        if not issuer:
            raise ValueError("no approver is configured")
        fields["approver"] = {"issuer": issuer, "subject": subject}
    try:
        doc = client.request(op, **fields)
    except BrokerError as exc:
        reason = getattr(exc, "reason", "") or type(exc).__name__
        if reason == "transport-error":
            raise ValueError("not reached (broker socket)") from None
        raise ValueError(f"{op} refused: {_clean(reason)}") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("fleet_stopped"), bool):
        raise ValueError(f"{op}: the answer has no fleet_stopped")
    return doc


def _change(point: Point, action: str, scope: str = "agents") -> None:
    """Ask ``point`` to ``stop`` or ``start``; ``scope`` ``all`` means something to the gateway
    alone."""
    if point.name == "broker":
        _broker(point, f"fleet-{action}")
        return
    prefixes = ("", "start_") if action == "stop" else ("start_", "")
    every_key = action == "stop" and scope == "all" and point.name == "gateway"
    query = "?scope=all" if every_key else ""
    _call(point, "POST", f"/admin/fleet/{action}{query}", _token(point, prefixes))


def _health(point: Point) -> tuple[dict[str, Any] | None, str]:
    """The health document and its description; NoFleetStop is the caller's to handle."""
    try:
        doc = (
            _broker(point, "health")
            if point.name == "broker"
            else _call(point, "GET", _HEALTH.get(point.name, "/health"), None)
        )
    except NoFleetStop:
        raise
    except ValueError as exc:
        return None, str(exc)
    return doc, _describe(doc)


def _say(line: str) -> None:
    print(line)


def _stop(point: Point, scope: str) -> bool:
    every_key = scope == "all" and point.name == "gateway"
    try:
        _change(point, "stop", scope)
        problem = ""
    except ValueError as exc:
        problem = str(exc)
    try:
        doc, state = _health(point)
    except NoFleetStop as exc:
        return _no_stop(point, str(exc))
    stopped = doc is not None and doc["fleet_stopped"]
    failed = f"; the stop request failed: {problem}" if problem else ""
    # stopped is not enough: a flag that was not stored does not hold over a restart
    narrow = every_key and stopped and (doc or {}).get("scope") != "all"
    reasons = [reason for _, reason in _held(doc or {})]
    # a stop file keeps the agents' stop over a restart, not a wider one the flag did not take
    lost = every_key and any(r in _UNSTORED for r in reasons)
    if stopped and not narrow and not lost and "set" in reasons:
        _say(f"{point.name}: {state}{failed}")
        return True
    if narrow:
        _say(f"{point.name}: NOT STOPPED for every key: {state}{failed}")
    elif stopped:
        _say(f"{point.name}: NOT STORED: {state}; a restart would start the fleet again{failed}")
    else:
        _say(f"{point.name}: NOT STOPPED: {problem or state}")
    _say(f"  stop it by hand on {point.where}:  sudo touch {shlex.quote(point.stop_file)}")
    if point.name == "broker":
        _say(
            "  the broker reads that file only where broker_fleet_stop_dir is set; without it:  "
            "sudo systemctl stop hnx-broker"
        )
    if every_key:
        _say("  (the stop file stops the agents' keys only: other services' keys are served)")
    return False


def _no_stop(point: Point, why: str) -> bool:
    _say(f"{point.name}: NOT STOPPED: {why}")
    _say(f"  stop its service on {point.where} instead (in its application directory:")
    _say("  sudo docker compose stop); a stop file there is read by nothing")
    return False


def _start(point: Point) -> bool:
    try:
        _change(point, "start")
        problem = ""
    except ValueError as exc:
        problem = str(exc)
    try:
        doc, state = _health(point)
    except NoFleetStop as exc:
        _say(f"{point.name}: {exc}")
        return False
    if doc is not None and not doc["fleet_stopped"] and not problem:
        _say(f"{point.name}: running")
        return True
    _say(f"{point.name}: {state}" + (f"; the start request failed: {problem}" if problem else ""))
    if doc is not None and any(s == "stop-file" for s, _ in _held(doc)):
        _say(
            f"  a stop file still holds it; on {point.where}:  "
            f"sudo rm {shlex.quote(point.stop_file)}"
        )
    return False


def _status(point: Point) -> bool:
    try:
        doc, state = _health(point)
    except NoFleetStop as exc:
        _say(f"{point.name}: {exc}")
        return False
    _say(f"{point.name}: {state if doc is not None else 'UNKNOWN: ' + state}")
    return doc is not None


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="hnx fleet", description="stop every agent run, or start")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, text in (
        ("stop", "stop agent runs at every listed point"),
        ("start", "start again (the operator only; a stop file is removed by hand)"),
        ("status", "what every listed point reports"),
    ):
        p = sub.add_parser(name, help=text)
        p.add_argument("--config", default=os.environ.get(CONFIG_ENV), help=f"or {CONFIG_ENV}")
        if name == "stop":
            p.add_argument("--scope", choices=("agents", "all"), default="agents")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if not args.config:
            raise ConfigError(f"no configuration: pass --config or set {CONFIG_ENV}")
        points = load_points(args.config)
    except ConfigError as exc:
        print(f"hnx fleet: {exc}", file=sys.stderr)
        if args.cmd == "stop":
            print(
                f"hnx fleet: to stop by hand, on each point's host:  sudo touch {STOP_FILE}",
                file=sys.stderr,
            )
        return 2
    act = {"stop": lambda p: _stop(p, args.scope), "start": _start, "status": _status}[args.cmd]
    results = [act(p) for p in points]  # every point, whatever fails
    listed = {p.name for p in points}
    unasked = [name for name in COVERED if name not in listed]
    for name in unasked:
        _say(f"{name}: not listed, so nothing was asked of it")
    ok = all(results)
    if unasked:
        _say(f"Nothing is known about the {' and the '.join(unasked)}.")
    elif ok:
        _say(_ALL[args.cmd])
    if args.cmd == "stop" and args.scope == "all" and "gateway" not in listed:
        _say("--scope all NOT DONE: only the gateway can refuse other services' keys.")
        ok = False
    return 0 if ok else 1
