# SPDX-License-Identifier: Apache-2.0
"""PARLEY's settings file (YAML) and its checks. Unknown keys are refused at every level.

::

    listen_host: LOOPBACK           # loopback; with ``public_url`` set, the one address of the guest
                                    # the edge reaches (a firewall admits the edge only)
    listen_port: 8765               # 1024-65535
    public_url: https://HOST        # optional: the page's address at the edge, scheme included, no
                                    # path; the only Host and Origin the page and /ws accept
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
      vault:                        # the vault server's loopback listener (``listen_loopback``)
        url: http://LOOPBACK:PORT/mcp
        case_text: true             # agent-written titles: unlabelled data is red (ADR-0033)
        tools: [list_proposals_waiting]
    notify:                         # optional: where the details go (ADR-0059 decision 11), as the
      broker_socket: /run/broker.sock   # broker's ``notify.post``, which holds the operator's one ntfy
      channel: parley               # topic, the TLP gate (the site declares the channel ``red``) and
                                    # the audit; PARLEY holds no ntfy address, topic or token
    approvals:                      # optional: the tool list_approvals_waiting, the broker's read-only
      broker_socket: /run/broker.sock   # ``approvals-waiting`` (its caller entry needs approvals_view);
                                    # the server name ``approvals`` is then reserved
      proposal_actions: [vault.gate]    # optional: actions that file a waiting proposal again for
                                    # its verdict; counted as proposals, not listed as approvals
    tts:                            # speech: the lab's ``tts`` service installed for PARLEY alone,
      service: parley-tts           # named by its registry row (no address here); the voice is that
      voice: example                # service's own (reserved: the service has one voice)
      speed: 1.0                    # 0.5 to 2.0, pitch kept: the returned audio is time-stretched
      pause_ms: 300                 # between two sentences, 0 to 2000
      timeout_s: 10                 # one sentence's synthesis, 1 to 120; then the text on the page
    stt:                            # speech to text. Either local (the keys below: weights from the model
                                    # store, never fetched) or a service: ``service: parley-stt`` names the
                                    # registry row of the lab's ``stt_service`` (no address here, no other
                                    # key but ``timeout_s``)
      model_dir: /path/to/model     # the store's directory of the converted weights
      revision: 0123456789abcdef0123456789abcdef01234567   # the pinned revision (40 hex)
      device: cpu                   # cpu or cuda
      compute_type: int8
      timeout_s: 5                  # one window's transcription, 1 to 60; then "not understood"
    talk:                           # push-to-talk (ADR-0059 decision 3), every key optional
      key: Space                    # a KeyboardEvent.code that opens the window while the page has focus
      max_talk_s: 30                # a window closes by itself after this and says so
      idle_close_s: 900             # a connection idle this long is closed
    pronunciation_file: /path/to/pronunciation.yml   # optional: a site list of respellings applied
                                    # only to the text sent to the voice (see pronunciation.py)
    limits:                         # every key optional
      max_tool_calls: 4             # per turn
      max_rounds: 3                 # model rounds per turn; the last one has no tools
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
from homelabnext.parley.pronunciation import (
    IDENTITY,
    Pronunciation,
    PronunciationError,
    load_pronunciation,
)

__all__ = [
    "Approvals",
    "Limits",
    "Llm",
    "Notify",
    "ServerGrant",
    "Settings",
    "SettingsError",
    "Stt",
    "Talk",
    "Tts",
    "load_settings",
    "read_api_key",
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
    """Speech synthesis: ``service`` names the registry row of the speech service (no stock voice
    and no other engine: with none set, or when it fails, the answer is text only); ``voice`` is
    reserved; ``speed`` 1.0 leaves the audio untouched."""

    service: str | None = None
    voice: str | None = None
    speed: float = 1.0
    pause_ms: int = 300
    timeout_s: float = 10.0


@dataclass(frozen=True)
class Stt:
    """Speech to text: the model store's directory and the pinned revision it must be, or (``service``)
    the registry row of the speech-to-text service, in which case the local keys are empty."""

    model_dir: str = ""
    revision: str = ""
    device: str = "cpu"
    compute_type: str = "int8"
    timeout_s: float = 5.0
    service: str | None = None


@dataclass(frozen=True)
class Talk:
    key: str = "Space"
    max_talk_s: float = 30.0
    idle_close_s: float = 900.0


@dataclass(frozen=True)
class Notify:
    """The broker socket the details are posted through (``notify.post``) and the channel's name."""

    broker_socket: str
    channel: str = "parley"


@dataclass(frozen=True)
class Approvals:
    """The broker socket ``list_approvals_waiting`` reads (``approvals-waiting``, manifest 1.12), and
    the actions whose requests are proposals already listed by ``list_proposals_waiting``."""

    broker_socket: str
    proposal_actions: tuple[str, ...] = ()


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
    """``public_url`` is the page's address behind the edge (``https://name``): when set, the
    page accepts that ``Host`` and that ``Origin`` only; when ``None`` (a loopback page) the
    origin is ``http://`` plus the ``Host`` it was reached by."""

    listen_host: str
    listen_port: int
    llm: Llm
    servers: tuple[ServerGrant, ...]
    user: str = "operator"
    public_url: str | None = None
    tts: Tts = field(default_factory=Tts)
    stt: Stt | None = None
    talk: Talk = field(default_factory=Talk)
    notify: Notify | None = None
    approvals: Approvals | None = None
    limits: Limits = field(default_factory=Limits)
    pronunciation_file: str | None = None
    pronunciation: Pronunciation = IDENTITY  # the file's rules, checked when the settings load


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


_PUBLIC_HOST = re.compile(
    r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*"
)


def _public_url(path: Any, value: Any) -> str:
    """``https://host[:port]`` as the browser shows it: no path, query, login or IP literal."""
    shape = f"{path}: public_url is https://NAME (the page's name at the edge, no path)"
    if not isinstance(value, str):
        raise SettingsError(shape)
    parts = urllib.parse.urlsplit(value)
    try:
        port = parts.port
    except ValueError:
        raise SettingsError(shape) from None
    bad = parts.path not in ("", "/") or parts.query or parts.fragment or parts.username
    host = parts.hostname or ""
    if parts.scheme != "https" or bad or not _PUBLIC_HOST.fullmatch(host) or port == 0:
        raise SettingsError(shape)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise SettingsError(shape)
    return f"https://{host}" + (f":{port}" if port else "")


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


_BROKER_ACTION = re.compile(r"[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+")
_SOCKET = re.compile(r"/[A-Za-z0-9._~/-]{1,200}")
_REVISION = re.compile(r"[0-9a-f]{40}")
_KEY_CODE = re.compile(r"[A-Za-z][A-Za-z0-9]{0,15}")


def _number(path: Any, what: str, value: Any, lo: float, hi: float, whole: bool = False) -> Any:
    kind = int if whole else (int, float)
    if type(value) is bool or not isinstance(value, kind) or not lo <= value <= hi:
        raise SettingsError(f"{path}: {what} is a number from {lo} to {hi}")
    return value if whole else float(value)


def _tts(path: Any, doc: Any) -> Tts:
    d = _mapping(path, doc, "tts", {"service", "voice", "speed", "pause_ms", "timeout_s"})
    for key in ("service", "voice"):
        if key in d and not (isinstance(d[key], str) and _WORD.fullmatch(d[key])):
            raise SettingsError(f"{path}: tts.{key} is a plain name")
    return Tts(
        d.get("service"),
        d.get("voice"),
        _number(path, "tts.speed", d.get("speed", 1.0), 0.5, 2.0),
        _number(path, "tts.pause_ms", d.get("pause_ms", 300), 0, 2000, True),
        _number(path, "tts.timeout_s", d.get("timeout_s", 10.0), 1, 120),
    )


def _stt(path: Any, doc: Any) -> Stt:
    keys = {"model_dir", "revision", "device", "compute_type", "timeout_s", "service"}
    d = _mapping(path, doc, "stt", keys)
    if "service" in d:
        service = d["service"]
        if not (isinstance(service, str) and _WORD.fullmatch(service)):
            raise SettingsError(f"{path}: stt.service is a plain name")
        if d.keys() - {"service", "timeout_s"}:
            raise SettingsError(f"{path}: stt.service takes no local engine key")
        timeout = _number(path, "stt.timeout_s", d.get("timeout_s", 5.0), 1, 60)
        return Stt(service=service, timeout_s=timeout)
    model_dir = d.get("model_dir")
    if not (isinstance(model_dir, str) and _SOCKET.fullmatch(model_dir) and ".." not in model_dir):
        raise SettingsError(f"{path}: stt.model_dir is an absolute path")
    revision = d.get("revision")
    if not (isinstance(revision, str) and _REVISION.fullmatch(revision)):
        raise SettingsError(f"{path}: stt.revision is the pinned 40-hex revision")
    device = d.get("device", "cpu")
    if device not in ("cpu", "cuda"):
        raise SettingsError(f"{path}: stt.device is cpu or cuda")
    compute = d.get("compute_type", "int8")
    if not (isinstance(compute, str) and _WORD.fullmatch(compute)):
        raise SettingsError(f"{path}: stt.compute_type is a plain name")
    timeout = _number(path, "stt.timeout_s", d.get("timeout_s", 5.0), 1, 60)
    return Stt(model_dir, revision, device, compute, timeout)


def _talk(path: Any, doc: Any) -> Talk:
    d = _mapping(path, doc, "talk", {"key", "max_talk_s", "idle_close_s"})
    key = d.get("key", "Space")
    if not (isinstance(key, str) and _KEY_CODE.fullmatch(key)):
        raise SettingsError(f"{path}: talk.key is a key code such as Space or KeyT")
    return Talk(
        key,
        _number(path, "talk.max_talk_s", d.get("max_talk_s", 30.0), 1, 120),
        _number(path, "talk.idle_close_s", d.get("idle_close_s", 900.0), 10, 86400),
    )


def _notify(path: Any, doc: Any) -> Notify:
    d = _mapping(path, doc, "notify", {"broker_socket", "channel"})
    sock = d.get("broker_socket")
    if not (isinstance(sock, str) and _SOCKET.fullmatch(sock) and ".." not in sock):
        raise SettingsError(f"{path}: notify.broker_socket is an absolute path")
    channel = _text(path, d, "channel", _SERVICE, "notify.channel") if "channel" in d else "parley"
    return Notify(sock, channel)


def _approvals(path: Any, doc: Any) -> Approvals:
    d = _mapping(path, doc, "approvals", {"broker_socket", "proposal_actions"})
    sock = d.get("broker_socket")
    if not (isinstance(sock, str) and _SOCKET.fullmatch(sock) and ".." not in sock):
        raise SettingsError(f"{path}: approvals.broker_socket is an absolute path")
    actions = d.get("proposal_actions", [])
    if not isinstance(actions, list) or not all(
        isinstance(a, str) and _BROKER_ACTION.fullmatch(a) for a in actions
    ):
        raise SettingsError(f"{path}: approvals.proposal_actions is a list of broker action names")
    return Approvals(sock, tuple(actions))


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
    known = {
        "listen_host",
        "listen_port",
        "user",
        "public_url",
        "llm",
        "servers",
        "tts",
        "stt",
        "talk",
        "notify",
        "approvals",
        "limits",
        "pronunciation_file",
    }
    _mapping(path, doc, "the settings", known)
    for need in ("listen_host", "listen_port", "llm", "servers"):
        if doc.get(need) in (None, "", [], {}):
            raise SettingsError(f"{path}: {need} is required")
    try:
        host = ipaddress.ip_address(str(doc["listen_host"]))
    except ValueError:
        raise SettingsError(f"{path}: listen_host is one plain IP address") from None
    public = _public_url(path, doc["public_url"]) if "public_url" in doc else None
    if public is None and not host.is_loopback:
        raise SettingsError(
            f"{path}: listen_host is a loopback address (the page has no sign-on of its own;"
            " behind the edge name public_url)"
        )
    if host.is_unspecified or host.is_multicast:
        raise SettingsError(f"{path}: listen_host is one plain address, not all interfaces")
    port = doc["listen_port"]
    if type(port) is not int or not 1024 <= port <= 65535:
        raise SettingsError(f"{path}: listen_port is an integer from 1024 to 65535")
    user = doc.get("user", "operator")
    if not (isinstance(user, str) and _WORD.fullmatch(user)):
        raise SettingsError(f"{path}: user is a plain name")
    pron_file = doc.get("pronunciation_file")
    pron = IDENTITY
    if pron_file is not None:
        if not (
            isinstance(pron_file, str) and _SOCKET.fullmatch(pron_file) and ".." not in pron_file
        ):
            raise SettingsError(f"{path}: pronunciation_file is an absolute path")
        try:
            pron = load_pronunciation(pron_file)
        except PronunciationError as exc:
            raise SettingsError(f"{path}: {exc}") from None
    servers = _servers(path, doc["servers"])
    approvals = _approvals(path, doc["approvals"]) if "approvals" in doc else None
    if approvals is not None and any(g.name == "approvals" for g in servers):
        raise SettingsError(f"{path}: servers.approvals is reserved for the approvals setting")
    return Settings(
        listen_host=str(host),
        listen_port=port,
        llm=_llm(path, doc["llm"]),
        servers=servers,
        user=user,
        public_url=public,
        tts=_tts(path, doc["tts"]) if "tts" in doc else Tts(),
        stt=_stt(path, doc["stt"]) if "stt" in doc else None,
        talk=_talk(path, doc["talk"]) if "talk" in doc else Talk(),
        notify=_notify(path, doc["notify"]) if "notify" in doc else None,
        approvals=approvals,
        limits=_limits(path, doc["limits"]) if "limits" in doc else Limits(),
        pronunciation_file=pron_file,
        pronunciation=pron,
    )


def read_api_key(settings: Settings) -> str:
    """The model server's key, from its owner-only file; the error names the setting, never the value."""
    try:
        return read_secret_file(settings.llm.api_key_file, "llm.api_key_file", one_token=True)
    except SecretFileError as exc:
        raise SettingsError(str(exc)) from None
