# SPDX-License-Identifier: Apache-2.0
"""PARLEY's settings file (YAML) and its checks. Unknown keys are refused at every level.

::

    listen_host: LOOPBACK           # loopback only: the page has no sign-on of its own
    listen_port: 8765               # 1024-65535
    user: operator                  # the ``user`` of every tool-call record until the edge's identity
                                    # header is read (a later step)
    llm:
      service: gateway              # a registry row of the inference capability (ADR-0002)
      model: parley                 # the model or role alias
      api_key_file: /path/to/key    # an owner-only file holding the one key; never the key itself
      tlp_ceiling: red              # the endpoint's declared ceiling; below red, case text is off
    servers:                        # every MCP server, on loopback, and the exact tools granted
      cases:
        url: http://LOOPBACK:PORT/mcp
        case_text: true             # its tools return case text (needs ``llm.tlp_ceiling: red``)
        tools: [iris_list_cases]
      orchestration:
        url: http://LOOPBACK:PORT/mcp
        tools: [orch_queue_now, orch_running]
    ntfy:                           # optional: the operator's one existing topic, for the details
      topic: parley                 # 1-64 letters, digits, _ or -; the server comes from the
      service: notify               # registry row of this capability (default ``notify``)
      token_file: /path/to/token    # optional owner-only file holding an access token
    tts:                            # reserved (ADR-0059, operator's answers): one interface for
      service: kokoro               # speech synthesis, chosen here, so another voice is a settings
      voice: example                # change; nothing is spoken in this step
    limits:                         # every key optional
      max_tool_calls: 4             # per turn
      max_rounds: 3                 # model rounds per turn
      tool_timeout_s: 10
      model_first_token_s: 12
      model_turn_s: 30
      max_result_bytes: 262144      # the most a tool may answer before it is an error
      question_chars: 500
      max_spoken_words: 70          # the speech gate's limit per answer

The api key is read from its file by :func:`read_api_key` (the repository's one owner-only secret
reader) and held by the model client only.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from homelabnext import tlp
from homelabnext._http import is_loopback
from homelabnext._secretfile import SecretFileError, read_secret_file
from homelabnext._settingsdoc import read_settings_mapping

__all__ = [
    "Limits",
    "Llm",
    "Ntfy",
    "ServerGrant",
    "Settings",
    "SettingsError",
    "Tts",
    "load_settings",
    "read_api_key",
    "read_ntfy_token",
]

_SERVER = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_TOOL = re.compile(r"[a-z][a-z0-9_]{0,63}")
_SERVICE = re.compile(r"[a-z][a-z0-9-]{0,62}")
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}")
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_PATH = re.compile(r"/[A-Za-z0-9._~/-]*")
MAX_TOOLS_PER_SERVER = 32


class SettingsError(ValueError):
    """The settings file is missing, malformed or unsafe. A message never holds a secret."""


@dataclass(frozen=True)
class Llm:
    service: str
    model: str
    api_key_file: str
    tlp_ceiling: str | None = (
        None  # absent is ``red`` of nothing: an unlabelled endpoint is below red
    )


@dataclass(frozen=True)
class ServerGrant:
    name: str
    url: str
    tools: tuple[str, ...]
    case_text: bool = False


@dataclass(frozen=True)
class Tts:
    """Reserved: speech synthesis sits behind one settings-selected interface (a later step)."""

    service: str | None = None
    voice: str | None = None


@dataclass(frozen=True)
class Ntfy:
    """The one ntfy topic the details go to (ADR-0059 decision 11; no second channel)."""

    topic: str
    service: str = "notify"
    token_file: str | None = None


@dataclass(frozen=True)
class Limits:
    max_tool_calls: int = 4
    max_rounds: int = 3
    tool_timeout_s: float = 10.0
    model_first_token_s: float = 12.0
    model_turn_s: float = 30.0
    max_result_bytes: int = 262144
    question_chars: int = 500
    max_spoken_words: int = 70


_LIMIT_RANGES: dict[str, tuple[float, float, bool]] = {  # key: (low, high, whole number)
    "max_tool_calls": (1, 8, True),
    "max_rounds": (1, 6, True),
    "tool_timeout_s": (0.05, 20, False),
    "model_first_token_s": (0.05, 60, False),
    "model_turn_s": (0.05, 120, False),
    "max_result_bytes": (1024, 4 << 20, True),
    "question_chars": (1, 1000, True),
    "max_spoken_words": (5, 300, True),
}


@dataclass(frozen=True)
class Settings:
    listen_host: str
    listen_port: int
    llm: Llm
    servers: tuple[ServerGrant, ...]
    user: str = "operator"
    tts: Tts = field(default_factory=Tts)
    ntfy: Ntfy | None = None
    limits: Limits = field(default_factory=Limits)


def _mapping(path: Any, doc: Any, what: str, allowed: set[str]) -> Mapping[str, Any]:
    if not isinstance(doc, Mapping):
        raise SettingsError(f"{path}: {what} is a mapping")
    if unknown := sorted(str(k)[:40] for k in set(doc) - allowed):
        raise SettingsError(f"{path}: unknown setting(s) in {what}: {unknown}")
    return doc


def _text(path: Any, doc: Mapping[str, Any], key: str, shape: re.Pattern[str], what: str) -> str:
    value = doc.get(key)
    if not (isinstance(value, str) and shape.fullmatch(value)):
        raise SettingsError(f"{path}: {what} is missing or not a plain name")
    return value


def _llm(path: Any, doc: Any) -> Llm:
    d = _mapping(path, doc, "llm", {"service", "model", "api_key_file", "tlp_ceiling"})
    service = _text(path, d, "service", _SERVICE, "llm.service")
    model = _text(path, d, "model", _MODEL, "llm.model")
    key_file = d.get("api_key_file")
    if not (isinstance(key_file, str) and key_file):
        raise SettingsError(f"{path}: llm.api_key_file is a path to an owner-only file")
    ceiling = d.get("tlp_ceiling")
    if ceiling is not None:
        try:
            ceiling = str(tlp.parse(ceiling))
        except ValueError:
            raise SettingsError(f"{path}: llm.tlp_ceiling is a TLP label") from None
    return Llm(service, model, key_file, ceiling)


def _loopback_url(path: Any, name: str, url: Any) -> str:
    shape = f"{path}: servers.{name}.url is http://LOOPBACK:PORT/PATH (loopback, no login)"
    if not isinstance(url, str):
        raise SettingsError(shape)
    parts = urllib.parse.urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        port = None
    bad = parts.query or parts.fragment or parts.username or parts.password
    if parts.scheme != "http" or not port or bad or not _PATH.fullmatch(parts.path or "/"):
        raise SettingsError(shape)
    if not is_loopback(parts.hostname) or parts.hostname == "localhost" or ".." in parts.path:
        raise SettingsError(
            f"{path}: servers.{name}.url is a loopback address (the servers do not authenticate)"
        )
    return f"http://{parts.netloc}{parts.path or '/'}"


def _servers(path: Any, doc: Any) -> tuple[ServerGrant, ...]:
    if not isinstance(doc, Mapping) or not doc:
        raise SettingsError(f"{path}: servers is a mapping of at least one server")
    out: list[ServerGrant] = []
    granted: set[str] = set()
    for name, entry in doc.items():
        if not (isinstance(name, str) and _SERVER.fullmatch(name)):
            raise SettingsError(f"{path}: a server name is a plain lower-case name")
        d = _mapping(path, entry, f"servers.{name}", {"url", "tools", "case_text"})
        url = _loopback_url(path, name, d.get("url"))
        tools = d.get("tools")
        if (
            not isinstance(tools, list)
            or not 0 < len(tools) <= MAX_TOOLS_PER_SERVER
            or not all(isinstance(t, str) and _TOOL.fullmatch(t) for t in tools)
        ):
            raise SettingsError(f"{path}: servers.{name}.tools lists the exact tool names granted")
        if len(set(tools)) != len(tools) or granted & set(tools):
            raise SettingsError(f"{path}: servers.{name}.tools repeats a tool name")
        granted |= set(tools)
        case_text = d.get("case_text", False)
        if type(case_text) is not bool:
            raise SettingsError(f"{path}: servers.{name}.case_text is true or false")
        out.append(ServerGrant(name, url, tuple(tools), case_text))
    return tuple(out)


def _tts(path: Any, doc: Any) -> Tts:
    d = _mapping(path, doc, "tts", {"service", "voice"})
    for key in ("service", "voice"):
        if key in d and not (isinstance(d[key], str) and _WORD.fullmatch(d[key])):
            raise SettingsError(f"{path}: tts.{key} is a plain name")
    return Tts(d.get("service"), d.get("voice"))


_TOPIC = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _ntfy(path: Any, doc: Any) -> Ntfy:
    d = _mapping(path, doc, "ntfy", {"topic", "service", "token_file"})
    topic = _text(path, d, "topic", _TOPIC, "ntfy.topic")
    service = _text(path, d, "service", _SERVICE, "ntfy.service") if "service" in d else "notify"
    token = d.get("token_file")
    if token is not None and not (isinstance(token, str) and token):
        raise SettingsError(f"{path}: ntfy.token_file is a path to an owner-only file")
    return Ntfy(topic, service, token)


def _limits(path: Any, doc: Any) -> Limits:
    d = _mapping(path, doc, "limits", set(_LIMIT_RANGES))
    out: dict[str, Any] = {}
    for key, value in d.items():
        lo, hi, whole = _LIMIT_RANGES[key]
        kind = int if whole else (int, float)
        if type(value) is bool or not isinstance(value, kind) or not lo <= value <= hi:
            raise SettingsError(f"{path}: limits.{key} is a number from {lo} to {hi}")
        out[key] = value if whole else float(value)
    return Limits(**out)


def load_settings(path: str | Path) -> Settings:
    doc = read_settings_mapping(path, SettingsError)
    known = {"listen_host", "listen_port", "user", "llm", "servers", "tts", "ntfy", "limits"}
    _mapping(path, doc, "the settings", known)
    for need in ("listen_host", "listen_port", "llm", "servers"):
        if doc.get(need) in (None, "", [], {}):
            raise SettingsError(f"{path}: {need} is required")
    try:
        host = ipaddress.ip_address(str(doc["listen_host"]))
    except ValueError:
        raise SettingsError(f"{path}: listen_host is one plain IP address") from None
    if not host.is_loopback:
        raise SettingsError(f"{path}: listen_host is a loopback address (the page has no sign-on)")
    port = doc["listen_port"]
    if type(port) is not int or not 1024 <= port <= 65535:
        raise SettingsError(f"{path}: listen_port is an integer from 1024 to 65535")
    user = doc.get("user", "operator")
    if not (isinstance(user, str) and _WORD.fullmatch(user)):
        raise SettingsError(f"{path}: user is a plain name")
    return Settings(
        listen_host=str(host),
        listen_port=port,
        llm=_llm(path, doc["llm"]),
        servers=_servers(path, doc["servers"]),
        user=user,
        tts=_tts(path, doc["tts"]) if "tts" in doc else Tts(),
        ntfy=_ntfy(path, doc["ntfy"]) if "ntfy" in doc else None,
        limits=_limits(path, doc["limits"]) if "limits" in doc else Limits(),
    )


def read_ntfy_token(settings: Settings) -> str | None:
    """The ntfy access token from its owner-only file, or None when the settings name none."""
    if settings.ntfy is None or settings.ntfy.token_file is None:
        return None
    try:
        return read_secret_file(settings.ntfy.token_file, "ntfy.token_file", one_token=True)
    except SecretFileError as exc:
        raise SettingsError(str(exc)) from None


def read_api_key(settings: Settings) -> str:
    """The model server's key, from its owner-only file; the error names the setting, never the value."""
    try:
        return read_secret_file(settings.llm.api_key_file, "llm.api_key_file", one_token=True)
    except SecretFileError as exc:
        raise SettingsError(str(exc)) from None
