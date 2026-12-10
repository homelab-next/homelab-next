# SPDX-License-Identifier: Apache-2.0
"""``hnx orchestration verdict notify``: page the operator when an agent's answer says PAGE.

An agent on the runner has no notification tool of its own: it cannot page, and the controller's
events carry a job's usage, not its answer. The only place the verdict lives is the job record's
answer. This command reads the newest finished job of each configured agent through the
controller's job API, takes the verdict line out of its answer and reports it through the shared,
state-diffed :class:`~homelabnext.notify.Notifier`, so a standing PAGE is one page and the first
NO PAGE after it is the one recovery.

The contract an agent's prompt keeps: the answer's last line is exactly one of

    VERDICT: PAGE
    VERDICT: NO PAGE
    VERDICT: COULD NOT MEASURE

(markdown emphasis around the line is tolerated; the LAST such line counts). Three states per
agent, one notifier key (``agent-verdict/<agent_key>``):

* ``PAGE``: problem ``Agent verdict: PAGE`` (crit, priority 5);
* ``COULD NOT MEASURE``, an answer with no verdict line, a run that ended ``failed`` or
  ``budget_killed``, or (with ``max_age_s``) no finished run inside that age: problem
  ``Agent could not measure`` (warn). Nothing is judged from a blind run, and a blind run never
  reads as ``ok``: an agent that stops running is itself the thing to hear about;
* ``NO PAGE``: ``ok``, and the recovery goes out once if the key was in a problem state.

The titles are constant and carry no counts or agent names (the notify service groups by title:
LL-208 of the operator's register); the body's first line names the agent. A key moves between the
two problem states without a recovery in between: the new state is its own page.

Shadow jobs are ignored (they judge nothing real); a job still queued or running is not judged;
a cancelled job is skipped, so the verdict stays the last real run's.

The settings are one YAML file (``--config``)::

    controller_url: https://controller.example.internal   # scheme://host[:port], no path
    token_file: /etc/hnx/verdict/controller-token         # 0600; the controller's bearer token
    ca_file: /etc/hnx/verdict/ca.pem                      # optional, for a private CA
    allow_plaintext: false                                # http to a non-loopback host: never with a token
    state: /var/lib/hnx/verdict/notify.json               # the notifier's state (state-diff, rate limit)
    agents:
      - {agent_key: example-agent, max_age_s: 21600}      # max_age_s optional
    notify:
      topic: example-topic
      token_file: /etc/hnx/verdict/notify-token           # 0600; a publish token
      ceiling: red                                        # the channel's TLP ceiling (ADR-0033)
      domain: example.internal                            # resolves the notify capability
      allow_plaintext: false

``--no-notify`` judges and prints, sends nothing and keeps no state (a dry run, which is also how a
test path avoids paging the operator: with it nothing leaves the process). ``--now`` pins the
clock. A credential is read from a file only its owner may read, never from the command line.

Exit: 0 judged (whatever the verdicts), 2 usage or settings, 100 could not measure: the controller
could not be read or a page could not be delivered (1 is not used: a verdict is a finding, not a
fault of this command).
"""

from __future__ import annotations

import argparse
import json
import re
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext._cliargs import iso_when
from homelabnext._http import check_plaintext, credential_opener
from homelabnext.notify.core import Message, Notifier, SendError
from homelabnext.notify.core_pairs import AGENT_UNMEASURED, AGENT_VERDICT_PAGE

__all__ = [
    "AgentSetting",
    "Controller",
    "ControllerError",
    "Judgement",
    "Settings",
    "SettingsError",
    "judge",
    "load_settings",
    "main",
    "notify",
    "parse_verdict",
]

KEY_PREFIX = "agent-verdict/"
PAGE, NO_PAGE, UNMEASURED = "PAGE", "NO PAGE", "COULD NOT MEASURE"
#: the last line of an answer; markdown emphasis, a heading mark, a quote or a bullet around it is
#: tolerated, any other word on the line is not (a sentence that mentions a verdict is not one)
_VERDICT = re.compile(
    r"^[ \t>#*_`-]*VERDICT:[ \t]*(PAGE|NO PAGE|COULD NOT MEASURE)[ \t*_`.]*$", re.MULTILINE
)
_AGENT_KEY = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
_RUN_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")
#: states of a finished job that carry no verdict of their own
_BLIND_STATES = ("failed", "budget_killed")
#: terminal states this command looks past (they judge nothing: an operator's cancel)
_SKIPPED_STATES = ("cancelled",)
_MAX_BODY = 4 << 20
LIST_LIMIT = 20


class SettingsError(ValueError):
    """The settings file is missing, malformed or unsafe."""


class ControllerError(Exception):
    """The controller could not be read; the text names the class of failure, never a credential."""


@dataclass(frozen=True)
class AgentSetting:
    agent_key: str
    max_age_s: int | None = None


@dataclass(frozen=True)
class Settings:
    controller_url: str
    token_file: str
    state: str
    agents: tuple[AgentSetting, ...]
    ca_file: str | None = None
    allow_plaintext: bool = False
    notify: Mapping[str, Any] = field(default_factory=dict)


def _secret_from_file(path: str, what: str) -> str:
    p = Path(path)
    try:
        mode = p.stat().st_mode
        text = p.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SettingsError(f"{what}: cannot read {p}: {exc.strerror or exc}") from None
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise SettingsError(
            f"{what}: {p} is readable by group or others (mode {stat.S_IMODE(mode):04o}); it must be 0600"
        )
    if not text or any(c.isspace() or ord(c) < 33 for c in text):
        raise SettingsError(f"{what}: {p} is empty or is not one token")
    return text


def load_settings(path: str | Path) -> Settings:
    import yaml

    from homelabnext._yaml import safe_load

    try:
        doc = safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise SettingsError(f"{path} cannot be read as YAML ({type(exc).__name__})") from None
    if not isinstance(doc, Mapping):
        raise SettingsError(f"{path}: the settings are a mapping")
    allowed = {
        "controller_url",
        "token_file",
        "state",
        "agents",
        "ca_file",
        "allow_plaintext",
        "notify",
    }
    if unknown := sorted(set(doc) - allowed):
        raise SettingsError(f"{path}: unknown setting(s) {unknown}")
    for need in ("controller_url", "token_file", "state", "agents"):
        if doc.get(need) in (None, "", []):
            raise SettingsError(f"{path}: {need} is required")
    parts = urllib.parse.urlsplit(str(doc["controller_url"]))
    try:
        parts.port  # noqa: B018  (raises on a bad port)
    except ValueError:
        raise SettingsError(f"{path}: controller_url has a bad port") from None
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
        or parts.username
        or parts.password
    ):
        raise SettingsError(
            f"{path}: controller_url is scheme://host[:port], no path, query or login"
        )
    allow_plain = doc.get("allow_plaintext", False)
    if not isinstance(allow_plain, bool):  # "false" is truthy: never a guess about a token
        raise SettingsError(f"{path}: allow_plaintext is true or false")
    if not isinstance(doc["agents"], list):
        raise SettingsError(f"{path}: agents is a list")
    agents: list[AgentSetting] = []
    for item in doc["agents"]:
        if not isinstance(item, Mapping) or set(item) - {"agent_key", "max_age_s"}:
            raise SettingsError(f"{path}: an agent is {{agent_key, max_age_s?}}")
        key = item.get("agent_key")
        if not isinstance(key, str) or not _AGENT_KEY.fullmatch(key):
            raise SettingsError(f"{path}: agent_key is a lowercase agent key")
        age = item.get("max_age_s")
        if age is not None and not (type(age) is int and 60 <= age <= 90 * 86400):
            raise SettingsError(f"{path}: max_age_s is an integer from 60 to {90 * 86400}")
        if any(a.agent_key == key for a in agents):
            raise SettingsError(f"{path}: agent {key} is listed twice")
        agents.append(AgentSetting(key, age))
    notify_cfg = doc.get("notify") or {}
    if not isinstance(notify_cfg, Mapping):
        raise SettingsError(f"{path}: notify is a mapping")
    if (ca := doc.get("ca_file")) and not isinstance(ca, str):
        raise SettingsError(f"{path}: ca_file is a path")
    return Settings(
        controller_url=f"{parts.scheme}://{parts.netloc}",
        token_file=str(doc["token_file"]),
        state=str(doc["state"]),
        agents=tuple(agents),
        ca_file=doc.get("ca_file"),
        allow_plaintext=allow_plain,
        notify=dict(notify_cfg),
    )


class Controller:
    """The two reads of the controller's job API this command makes: the list of an agent's
    newest jobs and one job's record. A GET only; the token is read from its file for each call."""

    def __init__(self, settings: Settings, opener: Any = None, timeout: float = 20.0) -> None:
        self.s = settings
        self.timeout = timeout
        try:
            check_plaintext(
                settings.controller_url, credentials=True, allow_plaintext=settings.allow_plaintext
            )
        except ValueError as exc:
            raise SettingsError(str(exc)) from None
        self._open = opener or credential_opener(settings.ca_file).open

    def _get(self, path: str, params: Mapping[str, str] | None = None) -> Any:
        try:
            token = _secret_from_file(self.s.token_file, "token_file")
        except SettingsError as exc:
            raise ControllerError(str(exc)) from None
        url = (
            self.s.controller_url + path + (f"?{urllib.parse.urlencode(params)}" if params else "")
        )
        req = urllib.request.Request(
            url,
            method="GET",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        )
        try:
            with self._open(req, timeout=self.timeout) as resp:
                raw = resp.read(_MAX_BODY + 1)
        except urllib.error.HTTPError as exc:
            raise ControllerError(f"the controller answered HTTP {exc.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ControllerError(
                f"the controller could not be reached: {type(exc).__name__}"
            ) from None
        if len(raw) > _MAX_BODY:
            raise ControllerError("the controller's answer is too large")
        try:
            return json.loads(raw)
        except ValueError:
            raise ControllerError("the controller did not answer JSON") from None

    def newest(self, agent_key: str) -> list[dict[str, Any]]:
        doc = self._get("/jobs", {"agent": agent_key, "limit": str(LIST_LIMIT)})
        jobs = doc.get("jobs") if isinstance(doc, dict) else None
        if not isinstance(jobs, list):
            raise ControllerError("the job list is not a list")
        return [j for j in jobs if isinstance(j, dict)]

    def job(self, run_id: str) -> dict[str, Any]:
        if not _RUN_ID.fullmatch(run_id):
            raise ControllerError("a run id is not a plain id")
        doc = self._get(f"/jobs/{run_id}")
        if not isinstance(doc, dict):
            raise ControllerError("the job record is not an object")
        return doc


def parse_verdict(answer: Any) -> str | None:
    """The verdict of ``answer``: the LAST verdict line's word, or None when it has none."""
    if not isinstance(answer, str):
        return None
    found = _VERDICT.findall(answer)
    return found[-1] if found else None


@dataclass(frozen=True)
class Judgement:
    agent_key: str
    state: str  # ok | page | unmeasured
    verdict: str  # the word, or why there is none
    run_id: str | None
    detail: str
    answer: str = ""


def _age_s(job: Mapping[str, Any], now: float) -> float | None:
    when = job.get("finished_at") or job.get("created_at")
    if not isinstance(when, str):
        return None
    try:
        return now - datetime.fromisoformat(when.replace("Z", "+00:00")).astimezone(UTC).timestamp()
    except ValueError:
        return None


def judge(agent: AgentSetting, controller: Controller, now: float) -> Judgement | None:
    """The agent's state from its newest real finished job; None while a real job is still in
    flight (queued, running, awaiting inference: a retry of a failed run included), so the last
    judgement stands until it ends."""
    key = agent.agent_key
    jobs = [
        j
        for j in controller.newest(key)  # newest first
        if j.get("agent_key", key) == key
        and not j.get("shadow")
        and j.get("state") not in _SKIPPED_STATES
    ]
    if jobs and jobs[0].get("state") not in ("done", *_BLIND_STATES):
        return None
    if not jobs:
        return Judgement(key, "unmeasured", "no run", None, "no finished run of this agent is held")
    top = jobs[0]
    run_id = str(top.get("run_id") or "")
    age = _age_s(top, now)
    if agent.max_age_s is not None and (age is None or age > agent.max_age_s):
        got = "an unreadable time" if age is None else f"{int(age)} s ago"
        return Judgement(
            key, "unmeasured", "stale", run_id or None,
            f"the newest finished run ({run_id}) ended {got}; it should be within {agent.max_age_s} s",
        )  # fmt: skip
    if top.get("state") in _BLIND_STATES:
        why = top.get("failure_class") or top.get("state")
        return Judgement(
            key,
            "unmeasured",
            "failed run",
            run_id,
            f"run {run_id} ended {top.get('state')} ({why})",
        )
    answer = controller.job(run_id).get("response_body")
    answer = answer if isinstance(answer, str) else ""
    verdict = parse_verdict(answer)
    if verdict is None:
        return Judgement(
            key, "unmeasured", "no verdict", run_id,
            f"run {run_id} ended done but its answer has no `VERDICT:` line", answer,
        )  # fmt: skip
    if verdict == PAGE:
        return Judgement(
            key, "page", verdict, run_id, f"run {run_id}: the agent's verdict is PAGE", answer
        )
    if verdict == UNMEASURED:
        return Judgement(
            key, "unmeasured", verdict, run_id, f"run {run_id}: the agent could not measure", answer
        )
    return Judgement(key, "ok", verdict, run_id, f"run {run_id}: NO PAGE", answer)


def _excerpt(answer: Any, limit: int = 1500) -> str:
    text = answer.strip() if isinstance(answer, str) else ""
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


PAGE_PROBLEM, PAGE_RECOVERY = AGENT_VERDICT_PAGE
UNMEASURED_PROBLEM, UNMEASURED_RECOVERY = AGENT_UNMEASURED


def register(notifier: Notifier) -> None:
    notifier.register_pair(PAGE_PROBLEM, PAGE_RECOVERY)
    notifier.register_pair(UNMEASURED_PROBLEM, UNMEASURED_RECOVERY)


def notify(
    judgements: Sequence[Judgement], notifier: Notifier, *, topic: str | None = None
) -> list[str]:
    """Report each judgement; the keys of the messages sent. A PAGE carries the agent's own
    answer (cut) under its first line."""
    register(notifier)
    sent: list[str] = []
    for j in judgements:
        key = KEY_PREFIX + j.agent_key
        if j.state == "ok":
            msg = Message(key, AGENT_VERDICT_PAGE[1], f"{j.agent_key}: {j.detail}", topic=topic)
            if notifier.report(key, "ok", msg):
                sent.append(key)
            continue
        if j.state == "page":
            body = f"{j.agent_key}: {j.detail}"
            if j.answer:
                body += "\n\n" + _excerpt(j.answer)
            msg = Message(
                key, AGENT_VERDICT_PAGE[0], body, level="crit",
                tags=("rotating_light", j.agent_key), topic=topic,
            )  # fmt: skip
        else:
            msg = Message(
                key, AGENT_UNMEASURED[0], f"{j.agent_key}: {j.detail}", level="warn",
                tags=("warning", j.agent_key), topic=topic,
            )  # fmt: skip
        if notifier.report(key, j.state, msg, scope=j.agent_key):
            sent.append(key)
    return sent


def _build_notifier(settings: Settings) -> Notifier:
    from homelabnext.notify import CeilingSender, RateLimit, default_sender
    from homelabnext.notify.ceiling import ceiling_arg
    from homelabnext.registry import Resolver
    from homelabnext.state import StateStore

    n = settings.notify
    for need in ("topic", "token_file", "ceiling"):
        if not n.get(need):
            raise SettingsError(
                f"settings: notify.{need} is required to page (or give --no-notify)"
            )
    try:
        ceiling = ceiling_arg(str(n["ceiling"]))
    except argparse.ArgumentTypeError as exc:
        raise SettingsError(f"settings: notify.ceiling: {exc}") from None
    allow_plain = n.get("allow_plaintext", False)
    if not isinstance(allow_plain, bool):
        raise SettingsError("settings: notify.allow_plaintext is true or false")
    token_file = str(n["token_file"])
    _secret_from_file(token_file, "notify.token_file")  # refused now, read again at send time
    resolver = Resolver(domain=str(n["domain"])) if n.get("domain") else None
    sender = default_sender(
        default_topic=str(n["topic"]),
        auth=lambda: "Bearer " + _secret_from_file(token_file, "notify.token_file"),
        resolver=resolver,
        allow_plaintext=allow_plain,
    )
    store = StateStore(settings.state)
    limit = RateLimit(max_sends=6, window_s=3600.0, max_sends_all_scopes=30)
    return Notifier(CeilingSender(sender, ceiling), store, rate_limit=limit)


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="hnx orchestration verdict", description=__doc__.split("\n\n")[0]
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("notify", help="judge each configured agent's newest run and page a change")
    p.add_argument("--config", required=True, help="the settings file (YAML)")
    p.add_argument(
        "--now", type=iso_when, help="the clock (ISO 8601 with offset); default real time"
    )
    p.add_argument(
        "--no-notify", action="store_true", help="judge and print; page nobody, keep no state"
    )
    return ap


def main(argv: Sequence[str] | None = None, *, clock: Callable[[], float] | None = None) -> int:
    import time

    a = _parser().parse_args(argv)
    now = a.now.timestamp() if a.now else (clock or time.time)()
    try:
        settings = load_settings(a.config)
        controller = Controller(settings)
        notifier = None if a.no_notify else _build_notifier(settings)
    except SettingsError as exc:
        print(f"hnx orchestration verdict notify: {exc}", file=sys.stderr)
        return 2
    judgements: list[Judgement] = []
    blind = False
    for agent in settings.agents:
        try:
            j = judge(agent, controller, now)
        except ControllerError as exc:
            blind = True
            print(f"hnx orchestration verdict notify: {agent.agent_key}: {exc}", file=sys.stderr)
            continue  # the controller being unreadable is not the agent being fine, or not
        if j is None:
            print(f"{agent.agent_key}: a run is in flight; the last judgement stands")
            continue
        judgements.append(j)
        print(f"{j.agent_key}: {j.state} ({j.verdict}) {j.detail}")
    if notifier is not None:
        try:
            sent = notify(judgements, notifier)
        except SendError as exc:
            print(
                f"hnx orchestration verdict notify: a page was not delivered: {exc}",
                file=sys.stderr,
            )
            return 100
        print(f"notifications sent: {len(sent)}")
    return 100 if blind else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
