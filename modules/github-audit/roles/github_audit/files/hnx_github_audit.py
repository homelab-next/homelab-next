#!/opt/hnx/current/bin/python
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: github-audit
#   kind: job
#   purpose: Pull an organization's GitHub audit log over HTTPS from a kept position, keep a closed list of fields per event (never an IP address, user agent or token), and stage the rows as gzip NDJSON batches in the object store for the lake writer's github_audit table.
#   owner: operator
#   trigger: [timer:github_audit/github-audit, role:github_audit]
#   inputs: no argument for a pull, or publish <metrics file> <textfile>; environment HNX_GHA_* and HNX_ENDPOINT_OBJECT_STORE; the read-only GitHub token in the systemd credential github-token (a file under CREDENTIALS_DIRECTORY, never an argument or a variable); the object store key pair in the root-only credentials file; runs under the hnx runtime release python
#   outputs: gzip NDJSON objects under <prefix>github_audit/dt=YYYY-MM-DD/hour=HH/ in the staging bucket, the position in <state dir>/state.json, a metrics file in node-exporter's text form (last run, last success, lag, token and rate-limit verdicts) and journal lines
#   installs_to: /usr/local/libexec/homelabnext/hnx-github-audit
#   exit:
#     "0": caught up, or stopped by the rate limit or the page budget with its position kept
#     "1": failed (token missing or refused, GitHub or the object store unreachable, no progress, unreadable position); the reason on stderr
#     "2": refused to start (a setting is missing or malformed)
"""github-audit: the organization's GitHub audit log into the lake (module ``github-audit``).

One run lists ``GET /orgs/{org}/audit-log`` oldest first, from the newest stored event's time less an
overlap (GitHub can list an event after a newer one), and follows the ``Link`` header's cursor. Each
position moves only AFTER the object store has accepted the rows, so a run killed or cut at any point
reads some events again and never skips one, and nothing on this host is the only copy of anything;
the ids staged within the overlap are remembered and not staged twice, and the lake writer's content key (``uid``, GitHub's ``_document_id``) absorbs the rest.

A row holds the fields of :data:`COLUMNS` and nothing else: an event is never copied whole. A value
that holds an e-mail or an IP address is replaced by ``[removed]``.
"""

from __future__ import annotations

import gzip
import hashlib
import ipaddress
import json
import logging
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from homelabnext import _http
from homelabnext import tlp as tlp_labels
from homelabnext.lake_staging import staged_line, staging_key
from homelabnext.state.store import StateLockBusy, file_lock

LOG = logging.getLogger("github-audit")
API = "https://api.github.com/"
TABLE = "github_audit"
TOKEN_CREDENTIAL = "github-token"
#: every column a row may hold (``tlp`` is added by the staging line's label)
COLUMNS = (
    "uid", "time", "action", "operation_type", "actor", "actor_is_bot", "actor_is_agent", "org",
    "repo", "user", "permission", "programmatic_access_type", "variable_name", "ruleset_id",
    "ruleset_name", "ruleset_enforcement", "ruleset_bypass_changed", "branch", "overridden_codes",
    "runner_name", "integration",
)  # fmt: skip
#: columns copied from the event's field of the same name, as text
PLAIN = (
    "action", "operation_type", "actor", "org", "repo", "user", "permission",
    "programmatic_access_type", "ruleset_id", "ruleset_name", "ruleset_enforcement", "branch",
    "overridden_codes", "runner_name",
)  # fmt: skip
MAX_TEXT = 256
MAX_REPLY = 16 * 1024 * 1024
#: requests left unused in the hour's limit, for the account's other readers
RATE_RESERVE = 100
ATTEMPTS = 4
#: rows staged as one object, after which the position is saved
CHUNK_ROWS = 5000
EMAIL = re.compile(r"[^\s@/]+@[^\s@/]+\.[A-Za-z]{2,}")
IPV4 = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\.?\d)"
)
ADDRESSLIKE = re.compile(r"[0-9A-Fa-f:.]{3,}")


class Refused(Exception):
    """A setting is missing or malformed."""


class Failed(Exception):
    """The run cannot go on; the position is kept."""


class TokenRefused(Failed):
    """The token is missing, or GitHub does not accept it for this organization."""


class RateLimited(Exception):
    """GitHub asks for a pause; the next run continues."""


# ----------------------------------------------------------------------------- rows


def _is_address(text: str) -> bool:
    for candidate in (text, text.strip("."), text.strip(":.")):
        try:
            ipaddress.ip_address(candidate)
            return True
        except ValueError:
            continue
    return False


def clean(value: Any) -> str | None:
    """``value`` as a bounded string, ``[removed]`` when it holds an e-mail or an IP address."""
    if value is None or value == "" or value == []:
        return None
    if isinstance(value, list | tuple):
        value = ",".join(str(v) for v in value)
    elif isinstance(value, dict):
        return None
    text = str(value)
    if (
        EMAIL.search(text)
        or IPV4.search(text)
        or any(_is_address(m) for m in ADDRESSLIKE.findall(text))
    ):
        return "[removed]"
    return text[:MAX_TEXT]


def event_ms(event: Mapping[str, Any]) -> int | None:
    """The event's time in epoch milliseconds (git events carry ``@timestamp`` alone)."""
    for name in ("@timestamp", "created_at"):
        value = event.get(name)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            return value
    return None


def event_uid(event: Mapping[str, Any]) -> str:
    """GitHub's ``_document_id``; without one, a digest of the whole event."""
    given = event.get("_document_id")
    if isinstance(given, str) and 0 < len(given) <= 128:
        return given
    body = json.dumps(event, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()


def rfc3339(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, UTC).isoformat(timespec="milliseconds")


def row_from_event(event: Mapping[str, Any], ms: int) -> dict[str, Any]:
    """The closed list of fields of one event; what is not named here is never stored."""
    row: dict[str, Any] = {"uid": event_uid(event), "time": rfc3339(ms)}
    for name in PLAIN:
        value = clean(event.get(name))
        if value is not None:
            row[name] = value
    for name in ("actor_is_bot", "actor_is_agent"):
        if isinstance(event.get(name), bool):
            row[name] = event[name]
    action = str(event.get("action", ""))
    # "key" means other things elsewhere (a deploy key): taken for Actions settings only
    if "actions_variable" in action or "actions_secret" in action:
        name = clean(event.get("key"))
        if name is not None:
            row["variable_name"] = name
    if action.startswith("repository_ruleset."):
        row["ruleset_bypass_changed"] = any(
            event.get(k)
            for k in (
                "ruleset_bypass_actors",
                "ruleset_bypass_actors_added",
                "ruleset_bypass_actors_deleted",
                "ruleset_bypass_actors_updated",
            )
        )
    if action.startswith("integration"):
        app = clean(event.get("integration")) or clean(event.get("name"))
        if app is not None:
            row["integration"] = app
    return row


# ----------------------------------------------------------------------------- settings


def _int(env: Mapping[str, str], name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(env.get(name) or default)
    except ValueError:
        raise Refused(f"{name} must be a whole number") from None
    if not low <= value <= high:
        raise Refused(f"{name} must be between {low} and {high}")
    return value


class Config:
    def __init__(self, env: Mapping[str, str]):
        def need(name: str) -> str:
            value = env.get(name, "")
            if not value:
                raise Refused(f"{name} is not set")
            return value

        self.org = need("HNX_GHA_ORG")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", self.org):
            raise Refused("HNX_GHA_ORG is not an organization name")
        self.include = env.get("HNX_GHA_INCLUDE") or "all"
        if self.include not in ("web", "git", "all"):
            raise Refused("HNX_GHA_INCLUDE is web, git or all")
        self.state_dir = Path(need("HNX_GHA_STATE_DIR"))
        self.bucket = need("HNX_GHA_STAGING_BUCKET")
        self.prefix = env.get("HNX_GHA_STAGING_PREFIX", "")
        try:
            self.tlp = str(tlp_labels.parse_stored(need("HNX_GHA_TLP")))
        except ValueError as exc:
            raise Refused(f"HNX_GHA_TLP: {exc}") from None
        self.overlap_s = _int(env, "HNX_GHA_OVERLAP_S", 7200, 60, 86400)
        self.lookback_days = _int(env, "HNX_GHA_LOOKBACK_DAYS", 7, 1, 180)
        self.max_pages = _int(env, "HNX_GHA_MAX_PAGES", 200, 1, 1500)
        self.metrics_file = env.get("HNX_GHA_METRICS_FILE", "")
        self.credentials_dir = env.get("CREDENTIALS_DIRECTORY", "")
        self.s3_allow_plaintext = env.get("HNX_GHA_S3_ALLOW_PLAINTEXT", "") == "true"


def read_token(cfg: Config) -> str:
    """The token from the unit's systemd credential; a missing or empty one fails the run."""
    if not cfg.credentials_dir:
        raise TokenRefused("no token: the unit gave no credentials directory")
    try:
        token = (Path(cfg.credentials_dir) / TOKEN_CREDENTIAL).read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise TokenRefused(f"no token: {type(exc).__name__} reading the credential") from None
    if not re.fullmatch(r"[A-Za-z0-9_]{20,255}", token):
        raise TokenRefused("no token: the credential is empty or not a token")
    return token


# ----------------------------------------------------------------------------- GitHub

#: ``fetch(url)`` -> ``(events, next url or None, requests left in the hour or None)``
Fetch = Callable[[str], "tuple[list[Any], str | None, int | None]"]


def next_link(header: str | None) -> str | None:
    for part in (header or "").split(","):
        match = re.match(r'\s*<([^>]*)>\s*;\s*rel="next"', part)
        if match:
            url = match.group(1)
            if not url.startswith(API):  # the token goes to this host and no other
                raise Failed("the next page's address is not on the API host")
            return url
    return None


def github_fetch(
    token: str, opener: Any = None, sleep: Callable[[float], None] = time.sleep
) -> Fetch:
    """GET with the bearer token: https only, no redirect, no proxy. A cut connection or a server
    error is tried again; a refusal or a rate limit is not."""
    opener = opener or _http.credential_opener()

    def once(url: str) -> tuple[list[Any], str | None, int | None]:
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "hnx-github-audit",
            },
        )
        with opener.open(req, timeout=60) as resp:
            body = json.loads(_http.read_bounded(resp, MAX_REPLY))
            left = resp.headers.get("X-RateLimit-Remaining")
            link = resp.headers.get("Link")
        if not isinstance(body, list):
            raise ValueError("the reply is not a list of events")
        return body, next_link(link), int(left) if left and left.isdigit() else None

    def fetch(url: str) -> tuple[list[Any], str | None, int | None]:
        why = ""
        for attempt in range(ATTEMPTS):
            if attempt:
                sleep(2**attempt)
            try:
                return once(url)
            except urllib.error.HTTPError as exc:
                headers = exc.headers or {}
                try:
                    said = exc.read(4096).lower()
                except Exception:  # the refusal stands without its text
                    said = b""
                exc.close()
                if exc.code == 429 or (
                    exc.code == 403
                    and (
                        headers.get("Retry-After")
                        or headers.get("X-RateLimit-Remaining") == "0"
                        or b"rate limit" in said  # a secondary limit may carry neither header
                    )
                ):
                    raise RateLimited(f"HTTP {exc.code}") from None
                if exc.code in (401, 403, 404):
                    raise TokenRefused(
                        f"GitHub refused the token: HTTP {exc.code} (expired or revoked, "
                        "without the audit log permission, or not an organization owner's)"
                    ) from None
                if exc.code < 500:
                    raise Failed(f"GitHub answered HTTP {exc.code}") from None
                why = f"HTTP {exc.code}"
            except Failed:
                raise
            except Exception as exc:  # a cut or timed-out connection, or half a body
                why = type(exc).__name__
        raise Failed(f"GitHub unreachable after {ATTEMPTS} attempts: {why}")

    return fetch


def first_url(org: str, include: str, since_ms: int) -> str:
    since = datetime.fromtimestamp(since_ms / 1000, UTC).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    query = urllib.parse.urlencode(
        {"include": include, "order": "asc", "per_page": 100, "phrase": f"created:>={since}"}
    )
    return f"{API}orgs/{org}/audit-log?{query}"


# ----------------------------------------------------------------------------- the position


def load_state(path: Path) -> dict[str, Any]:
    """The kept position. A damaged file fails the run: starting over silently could leave a gap."""
    fresh = {"watermark_ms": None, "seen": {}, "last_success": None, "events_total": 0}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return fresh
    except (OSError, ValueError) as exc:
        raise Failed(f"the position file {path} cannot be read: {type(exc).__name__}") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("seen"), dict):
        raise Failed(f"the position file {path} is not this job's form")
    return {**fresh, **doc}


def save_state(path: Path, state: Mapping[str, Any]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(state, handle, sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


# ----------------------------------------------------------------------------- one run


class Stager:
    """The rows read and not yet staged, as one gzip NDJSON object in the lake writer's layout."""

    def __init__(self, store: Any, cfg: Config, now: datetime):
        self.store, self.cfg, self.now = store, cfg, now
        self.rows: list[dict[str, Any]] = []

    def flush(self) -> None:
        if not self.rows:
            return
        lines = "".join(staged_line(r, self.cfg.tlp) + "\n" for r in self.rows).encode("utf-8")
        name = hashlib.sha256(lines).hexdigest()[:32]  # the same rows again take the same name
        key = staging_key(self.cfg.prefix, TABLE, self.now, name)
        try:
            self.store.put(self.cfg.bucket, key, gzip.compress(lines, mtime=0))
        except Exception as exc:  # the store or the network: the position stays where it is
            raise Failed(f"the object store did not take the rows: {type(exc).__name__}") from None
        LOG.info("staged %s (%d rows)", key, len(self.rows))
        self.rows.clear()


def pull(cfg: Config, fetch: Fetch, stager: Stager, now: datetime, result: dict[str, Any]) -> None:
    """Page from the kept position; the position is saved only after its rows are staged."""
    path = cfg.state_dir / "state.json"
    state = load_state(path)
    start_mark = state["watermark_ms"]
    overlap = cfg.overlap_s * 1000
    if start_mark is None:
        since = int((now - timedelta(days=cfg.lookback_days)).timestamp() * 1000)
    else:
        since = start_mark - overlap

    def commit() -> None:
        stager.flush()
        floor = (state["watermark_ms"] or 0) - overlap
        state["seen"] = {k: v for k, v in state["seen"].items() if v >= floor}
        state["events_total"] += result["new"] - result["counted"]
        result["counted"] = result["new"]
        save_state(path, state)

    url: str | None = first_url(cfg.org, cfg.include, since)
    pages = 0
    try:
        while url and pages < cfg.max_pages:
            events, url, left = fetch(url)
            pages += 1
            for event in events:
                if not isinstance(event, Mapping):
                    raise Failed("an event in the reply is not an object")
                ms = event_ms(event)
                if ms is None:  # passing over it would lose it unseen
                    raise Failed("an event has no usable time: GitHub's form changed")
                uid = event_uid(event)
                if uid in state["seen"]:
                    continue
                stager.rows.append(row_from_event(event, ms))
                state["seen"][uid] = ms
                state["watermark_ms"] = max(ms, state["watermark_ms"] or 0)
                result["new"] += 1
            if len(stager.rows) >= CHUNK_ROWS:
                commit()
            if url and left is not None and left <= RATE_RESERVE:
                raise RateLimited(f"{left} requests left in this hour")
    except (Failed, RateLimited):
        commit()  # keep what was read before the stop (a store that is away raises instead)
        raise
    if url is None:
        result["caught_up"] = True
        state["last_success"] = int(now.timestamp())
    commit()
    if url and state["watermark_ms"] == start_mark:
        raise Failed(
            f"no progress in {cfg.max_pages} pages: raise the page budget or lower the overlap"
        )


def render_metrics(result: Mapping[str, Any], now: datetime) -> str:
    state = result.get("state") or {}
    lines: list[str] = []

    def gauge(name: str, help_: str, value: float | int, kind: str = "gauge") -> None:
        full = f"hnx_github_audit_{name}"
        lines.extend([f"# HELP {full} {help_}", f"# TYPE {full} {kind}", f"{full} {value}"])

    stamp = int(now.timestamp())
    gauge("last_run_timestamp_seconds", "unix time of the last run", stamp)
    gauge("last_run_ok", "1 when the last run had no failure", int(not result["error"]))
    gauge("token_refused", "1 when the token was missing or refused", int(result["token_refused"]))
    gauge(
        "rate_limited", "1 when the last run stopped at the rate limit", int(result["rate_limited"])
    )
    gauge(
        "events_total",
        "events staged since the position began",
        state.get("events_total", 0),
        "counter",
    )
    if state.get("last_success"):
        gauge(
            "last_success_timestamp_seconds",
            "unix time of the last run that reached the end of the log",
            state["last_success"],
        )
    mark = state.get("watermark_ms")
    if result["caught_up"]:
        gauge("lag_seconds", "0 when caught up, else the age of the newest stored event", 0)
    elif mark:
        gauge(
            "lag_seconds",
            "0 when caught up, else the age of the newest stored event",
            max(0, stamp - mark // 1000),
        )
    return "\n".join(lines) + "\n"


def write_metrics(path: Path, text: str) -> None:
    """Replaced whole; the unit's privileged step copies it into the node exporter's directory."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def publish(source: Path, target: Path) -> int:
    """Copy the metrics file into the node exporter's directory. Run as root by the unit, from a directory the
    module's user owns: a link, anything but a regular file, another owner's file or a large one is refused."""
    try:
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.stat(source.parent).st_uid:
                raise OSError("not the module's own regular file")
            data = handle.read(64 * 1024)
        tmp = target.with_name(target.name + ".tmp")
        tmp.write_bytes(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, target)
    except OSError as exc:
        print(f"github-audit: the metrics were not published: {exc}", file=sys.stderr)
        return 1
    return 0


def run_once(
    cfg: Config,
    store: Any,
    *,
    fetch: Fetch | None = None,
    clock: Callable[[], datetime] | None = None,
) -> int:
    now = (clock or (lambda: datetime.now(UTC)))()
    result: dict[str, Any] = {
        "new": 0, "counted": 0, "caught_up": False, "rate_limited": False,
        "token_refused": False, "error": None, "state": None,
    }  # fmt: skip
    state_path = cfg.state_dir / "state.json"
    try:
        load_state(state_path)  # a damaged position is said before anything else
        pull(cfg, fetch or github_fetch(read_token(cfg)), Stager(store, cfg, now), now, result)
    except RateLimited as exc:
        result["rate_limited"] = True
        LOG.warning("stopped at the rate limit (%s); the next run continues", exc)
    except TokenRefused as exc:
        result["token_refused"], result["error"] = True, str(exc)
    except Failed as exc:
        result["error"] = str(exc)
    except OSError as exc:
        result["error"] = f"{type(exc).__name__}: the position could not be written"
    except Exception as exc:  # whatever it is, the metrics must say the run failed
        result["error"] = f"unexpected {type(exc).__name__}"
    try:
        result["state"] = load_state(state_path)  # what is saved, not what was only read
    except Failed as exc:
        result["error"] = result["error"] or str(exc)
    if cfg.metrics_file:
        try:
            write_metrics(Path(cfg.metrics_file), render_metrics(result, now))
        except OSError as exc:
            result["error"] = (
                result["error"] or f"the metrics could not be written: {type(exc).__name__}"
            )
    LOG.info(
        "new=%d caught_up=%s rate_limited=%s",
        result["new"], result["caught_up"], result["rate_limited"],
    )  # fmt: skip
    if result["error"]:
        LOG.error("%s", result["error"])
        return 1
    return 0


def main(env: Mapping[str, str] | None = None, store: Any = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(name)s %(levelname)s %(message)s")
    env = os.environ if env is None else env
    try:
        cfg = Config(env)
        if store is None:
            from homelabnext.conform.adapters.s3 import make_object_store

            store = make_object_store(
                domain="unused",
                bucket_prefix="",
                access_key_env="HNX_GHA_S3_ACCESS_KEY",
                secret_key_env="HNX_GHA_S3_SECRET_KEY",
                region_env="HNX_GHA_S3_REGION",
                allow_plaintext=cfg.s3_allow_plaintext,
            )
        cfg.state_dir.mkdir(parents=True, exist_ok=True)
        with file_lock(cfg.state_dir / "lock", timeout=0):
            return run_once(cfg, store)
    except StateLockBusy:
        LOG.warning("another run holds the lock; nothing done")
        return 0
    except (Refused, ValueError, OSError, ImportError) as exc:
        LOG.error("cannot start: %s", exc if isinstance(exc, Refused) else type(exc).__name__)
        return 2


if __name__ == "__main__":
    if sys.argv[1:2] == ["publish"] and len(sys.argv) == 4:
        sys.exit(publish(Path(sys.argv[2]), Path(sys.argv[3])))
    if sys.argv[1:]:
        print("usage: hnx-github-audit [publish <source> <target>]", file=sys.stderr)
        sys.exit(2)
    sys.exit(main())
