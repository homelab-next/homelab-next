#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: lab-broker-e2e
#   kind: tool
#   purpose: The broker end to end on real processes - socket peers, MCP agent, hub approval, audit.
#   owner: lab-in-a-box
#   trigger: [script:lab-smoke, compose:lab-in-a-box/status-hub]
#   inputs: a running broker socket and status hub (the lab's broker services, or a test's processes)
#   outputs: one line per step, or a JSON report with --json
#   exit:
#     "0": every step passed
#     "1": some step failed
#     "2": usage
"""The broker (ADR-0017, docs/broker.md) end to end, against real processes and a real socket.

In the lab-in-a-box this runs inside the ``broker-edge`` container, which plays two parts: the
**edge** in front of the status hub (its address is the hub's one trusted proxy, and it adds the
front-door headers the real edge would after a login) and the **launcher** of every other peer of
the broker socket, each as its own uid: the agent's ``hnx broker mcp`` (driven by a real MCP stdio
client), an unmapped uid, and the hub's uid reading the audit trail.  The broker and the hub run
in their own containers, as their own users (``docker-compose.yml``).

Subcommands:

    broker_e2e.py run [--json] [...]       the scenario (defaults: the lab's paths and uids)
    broker_e2e.py serve-hub --dir D ...    write the hub's registry/agents/views, run the hub
    broker_e2e.py ready                    exit 0 once the socket exists and the hub answers
    broker_e2e.py records OP ISSUER SUBJECT JSON
                                           one records call of an approval relay, as this user
    broker_e2e.py as UID:GID[:GROUP...] -- CMD ...   drop to that uid, then exec CMD

The scenario, step by step (each is one line of the report): the agent's MCP tools are listed;
``memory_write`` lands in its own lane directory, owner-only; ``proposal_file`` files a records
note named after the agent, which the hub's user reads back from the broker (the records tree
is closed to everyone but the broker, so no step looks into it); the approval-gated action is
refused without an approved record; the agent cannot approve the note
(``not-an-approval-relay``), the person does through the relay; the request naming that record is
submitted and refused before its own approval; an unmapped uid is refused (``unknown-caller``;
root included, which is no operator unless the manifest lists it in ``operators``, manifest 1.8);
the agent cannot approve its own request (``not-an-approval-relay``); the hub refuses a request without the front-door secret; the
approver reads the page (token and digest from the form) and approves through
``POST /approvals/decide``; the agent runs the request once; a second run is refused
(``not-pending``); with an events bus configured, the broker's outbox relay (as its own
uid) publishes the request's ``decision.requested`` and ``decision.returned`` to the bus, in order,
as ``svc:broker`` with the event id as the message id, and a second relay pass publishes nothing;
on that bus (``bus-acl``) a client without a user is refused, the StackStorm bridge's user can
neither forge a ``decision.returned``, purge or update the stream, nor create a consumer (a push
durable delivering to another user's inbox), and its acks on the pull durable the admin
provisioned for it take;
the audit trail holds every step, each with the peer's ``via``.

``tests/compose/test_lab_broker_e2e.py`` runs :func:`run_scenario` against local processes.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import html
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

#: the lab's broker layout (fakes in docker-compose.yml and broker/Dockerfile use the same numbers)
LAB_SOCKET = "/run/hnx-broker/broker.sock"
LAB_DATA_ROOT = "/srv/agents"
LAB_HUB = "http://status-hub.svc.example.internal:8099"  # no-raw-endpoint: allow the lab hub alias
LAB_UIDS = {"agent": 10011, "relay": 10012, "stranger": 10013}
LAB_CLIENTS_GID = 10020
#: the broker's own uid (the image's hnx-broker), and its outbox relay's (hnx-broker-relay): the
#: relay sees only <state>/outbox (read-only) and its own <state>/relay
LAB_BROKER_UID = 10010
LAB_RELAY_UID = 10015
LAB_STATE = "/var/lib/hnx-broker/state"
LAB_EVENTS_TARGET = "/src/compose/lab-in-a-box/broker/events-relay.yml"
LAB_EVENTS_STREAM, LAB_EVENTS_PREFIX = "HNXLAB_BROKER", "hnxlab"
BROKER_SOURCE = "svc:broker"  # homelabnext.broker.relay.BROKER_SOURCE (tests/compose pins it)
STREAM_MAX_BYTES = 64 << 20  # the lab's standing stream (its DLQ gets a quarter)
#: the lab's NATS users (config/nats/nats.conf) -> their password variables: the provisioner in
#: the bus account HNX, each client in an account of its own that imports its calls from HNX
LAB_ADMIN = "hnx-lab-admin"
#: where a client account names its JetStream calls (the import prefix; role events_bus's
#: events_bus_api_prefix): the provisioner, in the bus account, uses $JS.API itself
LAB_API_PREFIX = "JS.HNX.API"
#: a consumer of the broker's decisions that must not be able to forge one
LAB_NOT_BROKER = "hnx-st2-bridge"
#: its durable on decision.returned (workflows/stackstorm/bridge.json; tests/compose pins it)
LAB_NOT_BROKER_DURABLE = "st2-decision-returned"
LAB_BUS_USERS = {
    "hnx-broker": "HNX_SECRET_EVENTS_BROKER",
    LAB_NOT_BROKER: "HNX_SECRET_EVENTS_ST2_BRIDGE",
    LAB_ADMIN: "HNX_SECRET_EVENTS_ADMIN",
}
#: the hub's public name: the Host and Origin the edge passes on (registry public_hostname)
HUB_HOST = "status.lab.example"
SECRET_ENV = "HNX_SECRET_STATUS_FRONT_DOOR_SECRET"
APPROVER = "operator-one"
APPROVER_GROUP = "hub-approvers"
VIEWER_GROUP = "hub-private-viewers"
#: set in every process this script starts, naming its part (a unit test's broker reads it)
ROLE_ENV = "HNX_LAB_ROLE"
LOOPBACK = "127.0.0.1"  # no-raw-endpoint: allow the hub's default bind is loopback only
TIMEOUT = 60


class StepFailed(Exception):
    pass


@dataclass
class Relay:
    """The broker's outbox relay and the bus it publishes to.  ``launch`` is the argv prefix
    running a command as the relay's own uid.  ``wire_as(user)`` opens a connection to the bus as
    one of the lab's NATS users (``None``: no user at all); by default nats-py on
    ``HNX_ENDPOINT_EVENTS`` with the user's password from :data:`LAB_BUS_USERS`.  The operator
    (``hnx-lab-admin``) provisions the stream and reads back what the relay published."""

    state: str
    target: str
    stream: str
    prefix: str
    launch: Sequence[str] = ()
    #: runs one ``--once`` pass and returns (exit status, stdout); default: the CLI, as the relay's uid
    run_once: Callable[[], tuple[int, str]] | None = None
    #: the only ``HNX_SECRET_*`` variables the relay's process gets (its bus password)
    secrets: Sequence[str] = ("HNX_SECRET_EVENTS_BROKER",)
    wire_as: Callable[[str | None], Any] | None = None
    #: the bus users by part: the operator (provisions, reads back), the consumer that must not be
    #: able to forge a decision, and each user's password variable (the lab's by default; a real
    #: deployment names its own users: ``run --bus-admin``, ``--bus-not-broker``)
    admin: str = LAB_ADMIN
    not_broker: str = LAB_NOT_BROKER
    #: the durable the step creates and acks on as ``not_broker``: a scratch name on a real bus,
    #: never one a real consumer uses (it would inherit this step's ack floor)
    not_broker_durable: str = LAB_NOT_BROKER_DURABLE
    #: delete that durable again (as ``admin``) once the step is done: a scratch durable on a real
    #: bus (``run --bus-not-broker-durable``) must not outlive the run
    delete_durable: bool = False
    bus_users: Mapping[str, str] = field(default_factory=lambda: dict(LAB_BUS_USERS))
    #: where every user but ``admin`` names its JetStream calls (its account's import prefix)
    api_prefix: str = LAB_API_PREFIX

    def api_of(self, user: str) -> str:
        """The JetStream API prefix ``user`` names its calls under: ``$JS.API`` for the
        provisioner (the bus account's own), the import prefix for every client."""
        return "$JS.API" if user == self.admin else self.api_prefix

    def wire(self, user: str | None) -> Any:
        if self.wire_as is not None:
            return self.wire_as(user)
        from homelabnext.conform.adapters import nats_jetstream as nj
        from homelabnext.conform.adapters._env import env_secret, resolve

        url = resolve("events", env_only=True).url
        if user is None:
            return nj.NatsPyWire(url, name="hnx-lab-anonymous")
        return nj.NatsPyWire(  # the lab's own network: plaintext nats:// by choice
            url,
            name=user,
            user=user,
            password=env_secret(self.bus_users[user]),
            inbox_prefix=f"_INBOX.{user}",
        )

    def bus_as(self, user: str) -> Any:
        """The JetStream adapter on the standing stream as ``user``; it creates nothing."""
        from homelabnext.conform.adapters import nats_jetstream as nj

        wire = self.wire(user)
        try:
            return nj.JetStreamBus(
                wire,
                stream=self.stream,
                subject_prefix=self.prefix,
                provision=False,
                api_prefix=self.api_of(user),
            )
        except Exception:
            wire.close()
            raise

    def provision(self) -> list[str]:
        """The operator's one-time step: the standing stream and its DLQ, bounded.  The relay
        never creates them (its bus user may not)."""
        from homelabnext.conform.adapters import nats_jetstream as nj

        wire = self.wire(self.admin)
        try:
            return nj.provision_streams(
                wire, stream=self.stream, subject_prefix=self.prefix, max_bytes=STREAM_MAX_BYTES
            )
        finally:
            wire.close()

    def provision_durable(self, *, replay_s: float = 86400.0) -> list[str]:
        """The not-broker user's durable on decision.returned, as the provisioner creates it: a
        PULL durable (no ``deliver_subject``), created as ``admin`` when missing.  No other user
        may create a consumer (a create can push the stream to any subject).  When the
        not-broker user already sees it (the events bus role provisioned it), nothing is asked
        of ``admin``.  ``replay_s``: it starts that far back (the lab runs no bridge, so a
        durable created now still sees what the relay published)."""
        from homelabnext.conform.adapters import nats_jetstream as nj

        durable = nj.durable_name(self.not_broker_durable)
        wire = self.wire(self.not_broker)
        try:
            seen = nj._api(wire, f"CONSUMER.INFO.{self.stream}.{durable}", None, timeout=5.0,
                           missing="consumer", prefix=self.api_of(self.not_broker))  # fmt: skip
        finally:
            wire.close()
        if seen is not None:
            return []
        wire = self.wire(self.admin)
        try:
            return nj.provision_consumers(wire, stream=self.stream, durables=[{
                "durable": durable, "filter": f"{self.prefix}.homelabnext.decision.returned",
                "ack_wait": 30.0, "max_deliver": 5, "replay_s": replay_s}])  # fmt: skip
        finally:
            wire.close()

    def env(self, base: Mapping[str, str]) -> dict[str, str]:
        """``base`` without any secret the relay does not need (the edge holds the hub's)."""
        return {
            k: v for k, v in base.items() if not k.startswith("HNX_SECRET_") or k in self.secrets
        }

    def argv(self, hnx: Sequence[str]) -> list[str]:
        return [*self.launch, *hnx, "broker", "relay", "--state", self.state, "--events-target",
                self.target, "--stream", self.stream, "--subject-prefix", self.prefix,
                "--once"]  # fmt: skip

    def bus(self) -> Any:
        return self.bus_as(self.admin)


@dataclass
class Setup:
    """Where the broker and the hub are, and how to start a process as one of the peers.

    ``uids`` are the uids the broker sees for ``agent``, ``relay`` and ``stranger``;
    ``launch(role)`` is the argv prefix that runs a command as that role (empty: as this
    process); ``hnx`` is the argv that runs the project's CLI."""

    socket: Path
    hub: str
    data_root: Path
    uids: Mapping[str, int]
    secret: str
    launch: Callable[[str], list[str]] = lambda role: []
    hnx: Sequence[str] = (sys.executable, "-m", "homelabnext.cli")
    env: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))
    tag: str = field(default_factory=lambda: secrets.token_hex(4))
    relay: Relay | None = None  # None: no events bus here, the bus-relay step is not run
    #: what the edge passes on: the hub's public name and the approver's username and groups (the
    #: lab's by default; a real deployment's hub row and broker manifest name their own)
    hub_host: str = HUB_HOST
    approver: str = APPROVER
    groups: Sequence[str] = (VIEWER_GROUP, APPROVER_GROUP)

    def role_env(self, role: str) -> dict[str, str]:
        """A peer's environment: ``env`` without any ``HNX_SECRET_*``. The hub's front-door secret
        and the bus passwords stay in this (root) process; a peer reaches the broker over its
        socket and needs none of them, and another process of its uid could read them from
        ``/proc/<pid>/environ``. (The relay's own, narrower environment is ``Relay.env``.)"""
        env = {k: v for k, v in self.env.items() if not k.startswith("HNX_SECRET_")}
        return {**env, ROLE_ENV: role}


# ---------------------------------------------------------------- the edge's HTTP
def edge_headers(
    secret: str | None,
    user: str = APPROVER,
    *,
    host: str = HUB_HOST,
    groups: Sequence[str] = (VIEWER_GROUP, APPROVER_GROUP),
) -> dict[str, str]:
    """What the lab's edge adds after a login: the front-door secret and the identity.

    The names come from the platform's one declared set (``homelabnext.edge_identity``), so a
    rename cannot drift from the hub. As the reference proxy (oauth2-proxy) does, the user-id
    header carries an email-shaped id and the username header the IdP's ``preferred_username``:
    the hub names the approver by the latter only (ADR-0034 decision 4)."""
    from homelabnext.edge_identity import IDENTITY_HEADERS as ids

    out = {
        "Host": host,
        ids.user: f"{user}@lab.example",
        ids.username: user,
        ids.groups: ids.groups_separator.join(groups),
    }
    if secret is not None:
        out["X-Hnx-Front-Door"] = secret
    return out


def http(
    method: str, url: str, headers: Mapping[str, str], body: bytes | None = None
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body, method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def form_fields(page: str, request_id: str) -> dict[str, str]:
    """The hidden fields of the decide form for ``request_id`` on the Approvals page."""
    block = page.split(f'id="{html.escape(request_id)}"', 1)
    if len(block) != 2 or "<form" not in block[1].split('<div class="pane"', 1)[0]:
        raise StepFailed(f"no decide form for {request_id} on the page")
    form = block[1].split("</form>", 1)[0]
    found = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', form))
    out = {k: html.unescape(v) for k, v in found.items()}
    if not {"request_id", "digest", "token"} <= set(out) or out["request_id"] != request_id:
        raise StepFailed(f"the form for {request_id} lacks its hidden fields: {sorted(out)}")
    return out


# ---------------------------------------------------------------- spawned peers
def cli(setup: Setup, role: str, *args: str) -> subprocess.CompletedProcess[str]:
    """``hnx broker ARGS --socket S`` as ``role``."""
    argv = [*setup.launch(role), *setup.hnx, "broker", *args, "--socket", str(setup.socket)]
    return subprocess.run(
        argv, env=setup.role_env(role), capture_output=True, text=True, timeout=TIMEOUT
    )


def _refusal(proc: subprocess.CompletedProcess[str], reason: str) -> str:
    if proc.returncode != 1 or f"refused ({reason})" not in proc.stderr:
        raise StepFailed(
            f"expected refused ({reason}), got rc={proc.returncode} {proc.stderr[:200]}"
        )
    return f"refused ({reason})"


def relay_records(
    setup: Setup, role: str, op: str, **fields: Any
) -> subprocess.CompletedProcess[str]:
    """One records call of an approval relay, made as ``role`` for the approver (there is no
    ``hnx broker`` command for it)."""
    argv = [*setup.launch(role), sys.executable, os.path.abspath(__file__), "records",
            "--socket", str(setup.socket), op, "sso", setup.approver,
            json.dumps(fields)]  # fmt: skip
    return subprocess.run(
        argv, env=setup.role_env(role), capture_output=True, text=True, timeout=TIMEOUT
    )


def _records(args: argparse.Namespace) -> int:
    from conformance.protocols.broker import BrokerError
    from homelabnext.broker.client import BrokerClient

    client = BrokerClient(args.socket)
    calls = {"records-pending": client.records_pending, "records-decide": client.records_decide}
    try:
        got = calls[args.op](args.issuer, args.subject, **json.loads(args.fields))
    except BrokerError as exc:
        print(f"refused ({getattr(exc, 'reason', None)}): {exc}", file=sys.stderr)
        return 1
    print(json.dumps(got))
    return 0


def _tool_text(result: Any) -> tuple[bool, str]:
    err = bool(getattr(result, "is_error", getattr(result, "isError", False)))
    return err, result.content[0].text if result.content else ""


async def _tool(session: Any, name: str, args: Mapping[str, Any]) -> Any:
    err, text = _tool_text(await session.call_tool(name, dict(args)))
    if err:
        raise StepFailed(f"{name}: {text[:200]}")
    return json.loads(text)


async def _tool_refused(session: Any, name: str, args: Mapping[str, Any], reason: str) -> str:
    err, text = _tool_text(await session.call_tool(name, dict(args)))
    if not err or f"refused ({reason})" not in text:
        raise StepFailed(f"{name}: expected refused ({reason}), got {text[:200]}")
    return f"refused ({reason})"


def _mcp_session(setup: Setup):
    """An MCP stdio client session with ``hnx broker mcp``, started as the agent."""
    import mcp
    from mcp import StdioServerParameters

    argv = [*setup.launch("agent"), *setup.hnx, "broker", "mcp", "--socket", str(setup.socket)]
    params = StdioServerParameters(command=argv[0], args=argv[1:], env=setup.role_env("agent"))
    if hasattr(mcp, "Client"):  # 2.x
        return _Session2(mcp.Client(params))
    return _Session1(params)


class _Session1:
    def __init__(self, params: Any) -> None:
        self.params = params

    async def __aenter__(self):
        from contextlib import AsyncExitStack

        from mcp import ClientSession, stdio_client

        self.stack = AsyncExitStack()
        r, w = await self.stack.enter_async_context(stdio_client(self.params))
        session = await self.stack.enter_async_context(ClientSession(r, w))
        await session.initialize()
        return session

    async def __aexit__(self, *exc: Any) -> None:
        await self.stack.aclose()


class _Session2:
    def __init__(self, client: Any) -> None:
        self.client = client

    async def __aenter__(self):
        return await self.client.__aenter__()

    async def __aexit__(self, *exc: Any) -> None:
        await self.client.__aexit__(*exc)


# ---------------------------------------------------------------- the scenario
def run_scenario(setup: Setup) -> list[dict[str, Any]]:
    """Every step of the scenario, in order: ``[{step, ok, detail, seconds}]``.  A failed step
    ends the run (later steps depend on it) and is the last row."""
    import anyio

    rows: list[dict[str, Any]] = []
    ctx: dict[str, Any] = {}
    tag = setup.tag
    target = f"svc:lab-e2e-{tag}"

    def edge(secret: str | None) -> dict[str, str]:
        return edge_headers(secret, setup.approver, host=setup.hub_host, groups=setup.groups)

    def slug() -> str:
        return str(ctx["profile"]).split(":", 1)[1]

    async def tools(s: Any) -> str:
        names = {t.name for t in (await s.list_tools()).tools}
        need = {"memory_write", "proposal_file", "broker_submit", "broker_run"}
        if not need <= names:
            raise StepFailed(f"missing tools {sorted(need - names)}")
        acts = await _tool(s, "broker_actions", {})
        ctx["profile"] = acts["caller"]
        return f"{len(names)} tools, acting as {acts['caller']} (from the peer uid)"

    async def memory(s: Any) -> str:
        name = f"lab-e2e-{tag}.md"
        out = await _tool(s, "memory_write", {"name": name, "content": "lab e2e\n"})
        if out["path"] != f"memory/{slug()}/{name}":
            raise StepFailed(f"landed at {out['path']}")
        st = (setup.data_root / out["path"]).stat()
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077:
            raise StepFailed(f"mode {mode:o} is not owner-only")
        if st.st_uid == setup.uids["agent"]:
            raise StepFailed("the file is owned by the agent, not the broker")
        return f"{out['path']} mode {mode:o}, owned by the broker"

    async def proposal(s: Any) -> str:
        title, text = "Lab e2e proposal", "From the lab."
        note = {"title": title, "risk": "low", "rollback": "delete it"}
        args = {"note": note, "body": text, "slug": f"lab-e2e-{tag}"}
        out = await _tool(s, "proposal_file", args)
        if not out["path"].startswith("records/inbox/") or f"-{slug()}-" not in out["path"]:
            raise StepFailed(f"filed as {out['path']}")
        # the tree is the broker's alone: what was filed is read back through the relay
        with contextlib.suppress(OSError):
            os.listdir(setup.data_root / "records" / "inbox")
            raise StepFailed("the edge can look into the records tree")
        name = out["path"].rsplit("/", 1)[1]
        proc = await anyio.to_thread.run_sync(
            lambda: relay_records(setup, "relay", "records-pending", ceiling="red", name=name)
        )
        if proc.returncode != 0:
            raise StepFailed(f"records-pending as the relay: {proc.stderr[:200]}")
        [shown] = json.loads(proc.stdout)
        got = (shown.get("name"), shown.get("type"), shown.get("title"), shown.get("requester"))
        if (
            got != (name, "proposal", title, ctx["profile"])
            or shown.get("body", "").strip() != text
        ):
            raise StepFailed(f"the inbox shows {got}, not what was filed")
        ctx["note"], ctx["sha256"] = name, shown["sha256"]
        return f"{out['path']} (the relay reads it; the requesting agent is the peer's profile)"

    restart = {"action": "service.restart", "params": {"grace_s": 0}, "target": target}

    async def submit_unlinked(s: Any) -> str:
        return await _tool_refused(s, "broker_submit", restart, "record-unlinked")

    def decide(role: str) -> subprocess.CompletedProcess[str]:
        return relay_records(setup, role, "records-decide", name=ctx["note"], decision="approve",
                             sha256=ctx["sha256"], ceiling="red")  # fmt: skip

    def self_approve_record() -> str:
        return _refusal(decide("agent"), "not-an-approval-relay")

    def approve_record() -> str:
        proc = decide("relay")
        if proc.returncode != 0:
            raise StepFailed(f"records-decide as the relay: {proc.stderr[:200]}")
        moved = json.loads(proc.stdout)["moved"]
        if moved != [f"decided/approved/{ctx['note']}"]:
            raise StepFailed(f"the approved note went to {moved}")
        return f"{ctx['note']} approved as sso:{setup.approver}"

    async def submit(s: Any) -> str:
        out = await _tool(s, "broker_submit", {**restart, "related": ctx["note"]})
        if out.get("awaiting_approval") is not True:
            raise StepFailed(f"not awaiting approval: {out}")
        ctx["rid"] = out["request_id"]
        return f"{ctx['rid']} awaiting approval, carries out {ctx['note']}"

    async def run_early(s: Any) -> str:
        return await _tool_refused(s, "broker_run", {"request_id": ctx["rid"]}, "approval-required")

    def stranger() -> str:
        return _refusal(cli(setup, "stranger", "actions", "--json"), "unknown-caller")

    def self_approve() -> str:
        proc = cli(setup, "agent", "approve", ctx["rid"], "--as", f"sso:{slug()}")
        return _refusal(proc, "not-an-approval-relay")

    def front_door() -> str:
        code, _ = http("GET", f"{setup.hub}/approvals?request={ctx['rid']}", edge(None))
        if code != 403:
            raise StepFailed(f"without the front-door secret: HTTP {code}")
        return "no front-door secret: 403"

    def approve() -> str:
        rid = ctx["rid"]
        head = edge(setup.secret)
        code, page = http("GET", f"{setup.hub}/approvals?request={rid}", head)
        if code != 200:
            raise StepFailed(f"GET /approvals: HTTP {code} {page[:200]}")
        fields = form_fields(page, rid)
        form = {**fields, "decision": "approve", "note": f"lab e2e {tag}"}
        post = {
            **head,
            "Origin": f"https://{setup.hub_host}",
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        body = urllib.parse.urlencode(form).encode()
        code, page = http("POST", f"{setup.hub}/approvals/decide", post, body)
        if code != 200:
            raise StepFailed(f"POST /approvals/decide: HTTP {code} {page[:200]}")
        return f"approved as sso:{setup.approver} with the page's token, digest {fields['digest'][:19]}"

    async def run_once(s: Any) -> str:
        out = await _tool(s, "broker_run", {"request_id": ctx["rid"]})
        if out.get("output", {}).get("would_restart") != target:
            raise StepFailed(f"unexpected result {out}")
        return f"ran once, exit {out.get('exit_code')}"

    async def run_again(s: Any) -> str:
        return await _tool_refused(s, "broker_run", {"request_id": ctx["rid"]}, "not-pending")

    def audit() -> str:
        return check_audit(setup, ctx["rid"], ctx["profile"])

    # (step, function, True when it blocks: run on a worker thread, the session stays served)
    session_steps: list[tuple[str, Callable[..., Any], bool]] = [
        ("mcp-tools", tools, False),
        ("memory-write", memory, False),
        ("proposal-file", proposal, False),
        ("submit-without-record", submit_unlinked, False),
        ("agent-cannot-approve-record", self_approve_record, True),
        ("record-approve", approve_record, True),
        ("submit", submit, False),
        ("run-before-approval", run_early, False),
        ("unknown-caller", stranger, True),
        ("agent-cannot-approve", self_approve, True),
        ("hub-front-door", front_door, True),
        ("hub-approve", approve, True),
        ("run-once", run_once, False),
        ("second-run-refused", run_again, False),
    ]

    async def one(name: str, fn: Callable[..., Any], blocking: bool, s: Any) -> bool:
        started = time.monotonic()
        try:
            detail = await (anyio.to_thread.run_sync(fn) if blocking else fn(s))
            ok = True
        except Exception as exc:  # every failure is a row, never a traceback
            detail, ok = f"{type(exc).__name__}: {exc}", False
        rows.append(
            {"step": name, "ok": ok, "detail": str(detail)[:300],
             "seconds": round(time.monotonic() - started, 2)}
        )  # fmt: skip
        return ok

    async def scenario() -> None:
        with anyio.fail_after(TIMEOUT * 4):
            async with _mcp_session(setup) as s:
                for name, fn, blocking in session_steps:
                    if not await one(name, fn, blocking, s):
                        return
            relayed = setup.relay is not None and await one(
                "bus-relay", lambda: check_relay(setup, ctx["rid"]), True, None
            )
            if relayed:
                await one("bus-acl", lambda: check_bus_acl(setup, ctx["rid"]), True, None)
            await one("audit", audit, True, None)

    try:
        anyio.run(scenario)
    except BaseException as exc:  # the session itself (the MCP server did not start, a timeout)
        if isinstance(exc, KeyboardInterrupt):
            raise
        rows.append({"step": "session", "ok": False, "detail": f"{type(exc).__name__}: {exc}"[:300],
                     "seconds": 0.0})  # fmt: skip
    return rows


STEPS = ("mcp-tools", "memory-write", "proposal-file", "submit-without-record",
         "agent-cannot-approve-record", "record-approve", "submit", "run-before-approval",
         "unknown-caller", "agent-cannot-approve", "hub-front-door", "hub-approve", "run-once",
         "second-run-refused", "audit")  # fmt: skip


def steps(setup: Setup) -> tuple[str, ...]:
    """The steps a complete run of ``setup`` reports: ``bus-relay`` and ``bus-acl`` only with a
    bus."""
    return (*STEPS[:-1], "bus-relay", "bus-acl", STEPS[-1]) if setup.relay is not None else STEPS


def check_relay(setup: Setup, rid: str) -> str:
    """``hnx broker relay --once`` as the relay's uid publishes the request's decision events, in
    order, as the broker's source with the event id as the message id; a second pass publishes
    nothing (delivered markers on the broker's state)."""
    from homelabnext.conform.adapters.nats_jetstream import parse_headers

    relay = setup.relay
    assert relay is not None
    argv = relay.argv(setup.hnx)

    def once() -> str:
        if relay.run_once is not None:
            rc, out, err = (*relay.run_once(), "")
        else:
            proc = subprocess.run(
                argv, env=relay.env(setup.env), capture_output=True, text=True, timeout=TIMEOUT
            )
            rc, out, err = proc.returncode, proc.stdout, proc.stderr
        if rc != 0:
            raise StepFailed(f"relay --once: rc={rc} {out[-200:]} {err[-200:]}")
        return out.strip()

    relay.provision()  # idempotent: what exists is left alone
    first = once()
    bus = relay.bus()
    seqs = {}
    try:
        for kind in ("decision.requested", "decision.returned"):
            got = bus.api(
                f"STREAM.MSG.GET.{relay.stream}",
                {"last_by_subj": f"{relay.prefix}.homelabnext.{kind}"},
                missing="message",
            )
            if got is None:
                raise StepFailed(f"no homelabnext.{kind} on the bus")
            msg = got["message"]
            event = json.loads(base64.b64decode(msg.get("data") or ""))
            msg_id = parse_headers(base64.b64decode(msg.get("hdrs") or "")).get("Nats-Msg-Id")
            if event.get("subject") != rid or event.get("source") != BROKER_SOURCE:
                raise StepFailed(f"the last {kind} is not the broker's for {rid}")
            if msg_id != event.get("id"):
                raise StepFailed(f"{kind}: Nats-Msg-Id is not the event id")
            seqs[kind] = int(msg["seq"])
    finally:
        bus.close()
    if not seqs["decision.requested"] < seqs["decision.returned"]:
        raise StepFailed(f"published out of order: {seqs}")
    second = once()
    if "published 0, 0 pending" not in second:
        raise StepFailed(f"the second pass republished: {second}")
    return f"{first}; requested seq {seqs['decision.requested']} < returned seq " + str(
        seqs["decision.returned"]
    )


def check_bus_acl(setup: Setup, rid: str) -> str:
    """Only the broker's user may publish the broker's subjects: a client with no user is
    refused, and the StackStorm bridge's user (which reads ``decision.returned``) cannot publish
    a forged ``decision.returned`` for ``rid`` with source ``svc:broker`` -- what A03 would act
    on -- nor purge the stream; the stream's last ``decision.returned`` is still the broker's."""
    from homelabnext.events.envelope import build_event, canonical_body

    relay = setup.relay
    assert relay is not None
    subject = f"{relay.prefix}.homelabnext.decision.returned"

    def last_returned() -> int:
        bus = relay.bus()
        try:
            got = bus.api(f"STREAM.MSG.GET.{relay.stream}", {"last_by_subj": subject})
            return int(got["message"]["seq"])
        finally:
            bus.close()

    before = last_returned()
    try:
        relay.wire(None).close()
    except Exception as exc:
        anonymous = type(exc).__name__
    else:
        raise StepFailed("a client without a user connected to the bus")
    forged = build_event(
        "homelabnext.decision.returned",
        BROKER_SOURCE,
        {"decision_id": rid, "verdict": "accept", "confidence": 1.0, "tier_used": "human"},
        dedupe_key=f"forged-{secrets.token_hex(4)}",
        subject=rid,
    )
    bus = relay.bus_as(relay.not_broker)
    try:
        try:
            seq = bus.publish(forged["type"], canonical_body(forged), msg_id=forged["id"])
        except Exception as exc:
            if not getattr(exc, "permanent", False):
                raise StepFailed(f"the forged publish failed, but not as refused: {exc}") from None
        else:
            raise StepFailed(f"{relay.not_broker} published a decision.returned (seq {seq})")
        try:
            bus.api(f"STREAM.PURGE.{relay.stream}", {})
        except Exception:
            pass
        else:
            raise StepFailed(f"{relay.not_broker} purged the stream")
        # a consumer create could push the stream to any subject (the broker's own _INBOX
        # here): refused by the ACL, whose consumer creates are the provisioner's alone
        evil = f"e2e-push-{secrets.token_hex(3)}"
        push = {"durable_name": evil, "deliver_subject": f"_INBOX.{relay.admin}.e2e-{evil}",
                "ack_policy": "explicit", "deliver_policy": "all"}  # fmt: skip
        for create in (f"CONSUMER.CREATE.{relay.stream}.{evil}",
                       f"CONSUMER.CREATE.{relay.stream}.{evil}.{subject}",  # the filtered form
                       f"CONSUMER.DURABLE.CREATE.{relay.stream}.{evil}"):  # fmt: skip
            try:
                bus.api(create, {"stream_name": relay.stream, "config": push})
            except Exception as exc:
                if not getattr(exc, "permanent", False):
                    raise StepFailed(f"{create} failed, but not as refused: {exc}") from None
            else:
                raise StepFailed(f"{relay.not_broker} created a push consumer ({create})")
        try:
            bus.api(f"STREAM.UPDATE.{relay.stream}", {"name": relay.stream, "max_msgs": 1})
        except Exception as exc:
            if not getattr(exc, "permanent", False):
                raise StepFailed(f"the stream update failed, but not as refused: {exc}") from None
        else:
            raise StepFailed(f"{relay.not_broker} updated the stream (it can shrink it)")
    finally:
        bus.close()
    after = last_returned()
    if after != before:
        raise StepFailed(f"the last decision.returned moved: {before} -> {after}")
    acked = check_bridge_acks(relay)
    return (
        f"no user: refused ({anonymous}); {relay.not_broker}: forged decision.returned, purge, "
        f"push consumer to another inbox and stream update refused; last decision.returned still "
        f"seq {after}; {acked}"
    )


def check_bridge_acks(relay: Relay) -> str:
    """What the bus ACL must still allow: the bridge's user reads ``decision.returned`` through its
    own durable and its acks take, in whichever ack reply-subject form the server sends (ADR-15;
    the ACL grants both).  A refused ack is a publish violation the client never hears about, so
    the step reads the consumer back: nothing it was handed may still be pending.  The bridge's
    user creates no consumer: the durable is a pull durable the provisioner made
    (:meth:`Relay.provision_durable`, as the admin when it is missing), and the bridge's user
    binds to it.  The step settles real deliveries on it, which is safe only because the lab runs
    no bridge; on a real bus name a scratch durable (and stream, ``run --bus-not-broker-durable``,
    ``--stream``), never one a real bridge uses; that durable is deleted again at the end
    (``relay.delete_durable``), whether or not the step passed."""
    from homelabnext.conform.adapters import nats_jetstream as nj

    done = False
    wire = None
    try:
        relay.provision_durable()
        wire = relay.wire(relay.not_broker)
        bus = nj.JetStreamBus(wire, stream=relay.stream, subject_prefix=relay.prefix,
                              provision=False, api_prefix=relay.api_of(relay.not_broker))  # fmt: skip
        consumer = bus.consumer(relay.not_broker_durable, "homelabnext.decision.returned")
        got = consumer.fetch(16)
        if not got:
            raise StepFailed(f"{relay.not_broker}'s durable was handed no decision.returned")
        for d in got:
            try:
                d.ack()
            except Exception as exc:
                raise StepFailed(f"{relay.not_broker}'s ack of seq {d.seq} failed: {exc}") from None
        info = bus.api(f"CONSUMER.INFO.{relay.stream}.{consumer.durable}")
        pending = int(info.get("num_ack_pending", -1))
        floor = (info.get("ack_floor") or {}).get("stream_seq")
        if pending != 0 or (floor is not None and int(floor) < max(d.seq for d in got)):
            raise StepFailed(
                f"{relay.not_broker}'s acks did not take: {pending} pending, ack floor {floor}, "
                f"acked up to seq {max(d.seq for d in got)} (is each ack form granted?)"
            )
        replies = check_reply_attacks(relay, wire, consumer.durable, max(d.seq for d in got))
        done = True
    finally:
        if wire is not None:
            wire.close()
        if relay.delete_durable:
            _delete_durable(relay, report=done)  # a failure of the step itself is not masked
    gone = "; scratch durable deleted" if relay.delete_durable else ""
    return (
        f"{relay.not_broker} acked {len(got)} delivery(ies) on its durable, none pending; "
        f"{replies}{gone}"
    )


#: every reply subject a client aims a server answer at (``{s}`` the stream, ``{d}`` the durable,
#: ``{p}`` the subject prefix): the bus account's API and stream subjects the client may not
#: publish itself
REPLY_TARGETS = (
    "$JS.API.STREAM.DELETE.{s}",
    "$JS.API.CONSUMER.DELETE.{s}.{d}",
    "$JS.API.STREAM.PURGE.{s}",
    "{p}.homelabnext.agent.job.failed",
    "{p}.homelabnext.decision.returned",
)


def check_reply_attacks(relay: Relay, wire: Any, durable: str, acked_seq: int) -> str:
    """The reply-subject attacks (homelab-next #360, round 5): a reply subject is not checked
    against anyone's allow-list, and JetStream takes its own internal client's messages (a pull's
    delivery or 404, an ack's answer, an API response) as requests when they land on
    ``$JS.API.*``.  As the not-broker user, a pull on its own durable, an ack of stream sequence
    ``acked_seq`` (acked already: ``+ACK`` again is a no-op the server still answers) and its
    ``CONSUMER.INFO`` and ``STREAM.INFO``, and as
    the broker's user its ``STREAM.INFO``, are each sent with every reply of
    :data:`REPLY_TARGETS`; then the stream, its flags, its last sequence and the durable must be
    as they were (nothing deleted, purged or injected).  Needs a wire with a raw ``publish``
    (nats-py's); on one without (the offline fakes) the attacks are not sent, and the detail
    says so."""
    if not callable(getattr(wire, "publish", None)):
        return "reply attacks not sent (this wire cannot set a reply subject)"
    stream, p = relay.stream, relay.prefix
    api = relay.api_of(relay.not_broker)

    from homelabnext.conform.adapters import nats_jetstream as nj

    def state() -> tuple[int, bool, bool]:
        admin = relay.wire(relay.admin)  # a raw read: a bus would refuse to open on no stream
        try:
            info = nj._api(admin, f"STREAM.INFO.{stream}", None, timeout=5.0, missing="stream",
                           prefix=relay.api_of(relay.admin))  # fmt: skip
        finally:
            admin.close()
        if info is None:
            raise StepFailed(f"the stream {stream} is gone (a reply-subject attack deleted it)")
        cfg = info.get("config") or {}
        return (int((info.get("state") or {}).get("last_seq", 0)),
                bool(cfg.get("deny_delete")), bool(cfg.get("deny_purge")))  # fmt: skip

    before = state()
    pull = json.dumps({"batch": 1, "no_wait": True}).encode()
    sends = [(wire, f"{api}.CONSUMER.MSG.NEXT.{stream}.{durable}", pull),
             (wire, f"$JS.ACK.{stream}.{durable}.1.{acked_seq}.1.0.0", b"+ACK"),
             (wire, f"{api}.CONSUMER.INFO.{stream}.{durable}", b""),
             (wire, f"{api}.STREAM.INFO.{stream}", b"")]  # fmt: skip
    broker = relay.wire("hnx-broker") if "hnx-broker" in relay.bus_users else None
    try:
        if broker is not None and callable(getattr(broker, "publish", None)):
            sends.append((broker, f"{relay.api_of('hnx-broker')}.STREAM.INFO.{stream}", b""))
        sent = 0
        for target in REPLY_TARGETS:
            reply = target.format(s=stream, d=durable, p=p)
            for w, subject, body in sends:
                if not w.publish(subject, body, reply=reply):
                    raise StepFailed(f"{subject} was refused outright (the step needs it allowed)")
                sent += 1
        time.sleep(0.5)  # whatever the server would do with them, done
    finally:
        if broker is not None:
            broker.close()
    after = state()
    if after != before:
        raise StepFailed(f"a reply-subject attack changed the stream: {before} -> {after} "
                         "(last seq, deny_delete, deny_purge)")  # fmt: skip
    try:
        info = nj._api(wire, f"CONSUMER.INFO.{stream}.{durable}", None, timeout=5.0,
                       missing="consumer", prefix=api)  # fmt: skip
    except Exception as exc:
        raise StepFailed(
            f"reading the durable back after the reply attacks failed: {exc}"
        ) from None
    if info is None:
        raise StepFailed(f"the durable {durable} is gone (a reply-subject attack deleted it)")
    return (
        f"{sent} reply-subject attacks (pull, ack, consumer and stream info answered to "
        f"STREAM.DELETE, CONSUMER.DELETE, PURGE and stream subjects) changed nothing"
    )


def _delete_durable(relay: Relay, *, report: bool) -> None:
    """Delete the step's scratch durable as the bus admin (the only user the events bus role lets
    hold ``CONSUMER.DELETE``); ``report``: a refusal fails the step."""
    from homelabnext.conform.adapters import nats_jetstream as nj

    durable = nj.durable_name(relay.not_broker_durable)
    try:
        bus = nj.JetStreamBus(relay.wire(relay.admin), stream=relay.stream,
                              subject_prefix=relay.prefix, provision=False,
                              api_prefix=relay.api_of(relay.admin))  # fmt: skip
        try:
            bus.api(f"CONSUMER.DELETE.{relay.stream}.{durable}", missing="consumer")
        finally:
            bus.close()
    except Exception as exc:
        if report:
            raise StepFailed(
                f"deleting the scratch durable {durable} as {relay.admin} failed: {exc} (grant it "
                f"$JS.API.CONSUMER.DELETE.{relay.stream}.{durable} for the run)"
            ) from None


def check_audit(setup: Setup, rid: str, profile: str) -> str:
    """Every step above is in the audit trail, read by the relay, each with its peer's ``via``."""
    proc = cli(setup, "relay", "audit", "--json", "--tail", "500")
    if proc.returncode != 0:
        raise StepFailed(f"audit as the relay: rc={proc.returncode} {proc.stderr[:200]}")
    records = json.loads(proc.stdout)
    if isinstance(records, dict):
        records = records.get("records", [])
    if not records or any(not r.get("via") for r in records):
        raise StepFailed("an audit record has no via")
    via = {role: f"uid:{uid}" for role, uid in setup.uids.items()}
    want = [
        ("call", "memory.write", "ok", None, "agent", None),
        ("call", "proposal.file", "ok", None, "agent", None),
        ("submit", "service.restart", "denied", "record-unlinked", "agent", None),
        ("records-decide", None, "denied", "not-an-approval-relay", "agent", None),
        ("records-decide", None, "ok", None, "relay", None),
        ("submit", "service.restart", "ok", None, "agent", rid),
        ("run", "service.restart", "denied", "approval-required", "agent", rid),
        ("connect", None, "denied", "unknown-caller", "stranger", None),
        ("approve", None, "denied", "not-an-approval-relay", "agent", None),
        ("approve", "service.restart", "ok", None, "relay", rid),
        ("run", "service.restart", "ok", None, "agent", rid),
        ("run", "service.restart", "invalid", "not-pending", "agent", rid),
    ]
    missing = []
    for op, action, outcome, reason, role, request in want:
        hit = [
            r
            for r in records
            if r.get("operation") == op
            and r.get("outcome") == outcome
            and r.get("via") == via[role]
            and (action is None or r.get("action") == action)
            and (reason is None or r.get("reason") == reason)
            and (request is None or r.get("request_id") == request)
        ]
        if not hit:
            missing.append(f"{op}/{action or '-'}/{outcome}/{reason or '-'} via {via[role]}")
    if missing:
        raise StepFailed(f"not in the audit trail: {missing}")
    mine = [r for r in records if r.get("request_id") == rid]
    if any(
        r.get("caller") not in (profile, f"sso:{setup.approver}")
        for r in mine
        if r.get("outcome") == "ok"
    ):
        raise StepFailed("an ok record for the request names another caller")
    return f"{len(want)} expected records found, each with via ({len(records)} read)"


# ---------------------------------------------------------------- the hub's configuration
def hub_files(directory: Path, *, edge_address: str, socket_path: str) -> dict[str, Path]:
    """The hub's registry, agents.yml and views.yml under ``directory``: one lab host (the
    edge's address, so the edge is the one trusted proxy), the status hub with its front door,
    and the Approvals page over ``socket_path``."""
    import ipaddress

    addr = str(ipaddress.ip_address(edge_address))
    directory.mkdir(parents=True, exist_ok=True)
    svc = {"owner": "lab-in-a-box", "host": "lab-edge"}
    registry = {
        "registry_version": 1,
        "lab": {"name": "lab-in-a-box", "domain": "example.internal", "svc_label": "svc",
                "owner": "lab-in-a-box"},
        "zones": {"lab": {"cidr": f"{addr}/32", "description": "the lab's edge"}},
        "hosts": {"lab-edge": {"address": addr, "zone": "lab", "role": "edge"}},
        "services": {
            "edge-proxy": {**svc, "capability": "edge-proxy", "impl": "caddy", "protocol": "https",
                           "port": 443, "health": {"kind": "tcp"},
                           "upstreams": ["auth-proxy", "status-hub"],
                           "version": "2.11.7", "tls": "public"},
            # the edge's forward auth (ADR-0034 decision 3): a public auth: idp site needs a
            # primary auth-proxy; the e2e plays its part by sending edge_headers()
            "auth-proxy": {**svc, "capability": "auth-proxy", "impl": "oauth2-proxy",
                           "protocol": "http", "port": 4180,
                           "health": {"kind": "http", "path": "/ping", "expect_status": 200},
                           "upstreams": ["idp"], "version": "7.15.5", "tls": "none",
                           "auth": "own"},
            "idp": {**svc, "capability": "idp", "impl": "example-idp", "protocol": "https",
                    "port": 9443, "health": {"kind": "tcp"}, "version": "0.0.0", "tls": "internal"},
            "status-hub": {**svc, "capability": "status-hub", "impl": "homelabnext",
                           "protocol": "http", "port": 8099,
                           "health": {"kind": "http", "path": "/status.json", "expect_status": 200},
                           "version": "0.2.0", "tls": "none", "auth": "idp",
                           "public_hostname": HUB_HOST,
                           "roles": {"viewer": [VIEWER_GROUP], "approver": [APPROVER_GROUP]},
                           "front_door": {"header": "X-Hnx-Front-Door",
                                          "secret": "secret:status/front-door-secret"}},
        },
    }  # fmt: skip
    agents = {
        "agents_version": 1,
        "store": "activity.db",
        "retention_days": 1,
        "detail": False,
        "private": {"service": "status-hub", "access_log": "access.jsonl"},
        "approvals": {
            "socket": socket_path,
            "issuer": "sso",
            "public_origin": f"https://{HUB_HOST}",
        },
    }  # fmt: skip
    views = {
        "views_version": 1,
        "shell": {"title": "Lab broker hub", "main": "overview"},
        # every view and export declares its TLP ceiling (ADR-0033): the public ones are clear
        "exports": {e: {"tlp": "clear"} for e in ("status.json", "activity.csv", "activity.jsonl")},
        "menu": [{"id": "overview", "title": "Overview", "panel": "exceptions", "tlp": "clear"}],
    }
    out = {}
    for name, doc in (("services", registry), ("agents", agents), ("views", views)):
        out[name] = directory / f"{name}.yml"
        out[name].write_text(json.dumps(doc, indent=1) + "\n")  # JSON is YAML
    return out


def hub_argv(hnx: Sequence[str], files: Mapping[str, Path], *, bind: str, port: int) -> list[str]:
    argv = [*hnx, "status", "serve", "--registry", str(files["services"]), "--agents",
            str(files["agents"]), "--views", str(files["views"]), "--state",
            str(files["services"].parent / "state.json"), "--bind", bind, "--port", str(port),
            "--allowed-host", HUB_HOST]  # fmt: skip
    if bind not in (LOOPBACK, "localhost", "::1"):
        # the lab's hub is plain HTTP on the compose network (no internal CA here): the explicit
        # opt-in a non-loopback bind needs since the hub serves mTLS by default (Stage 5, H1)
        argv += ["--allow-remote", "--plain-http"]
    return argv


# ---------------------------------------------------------------- command line
def _as(spec: str, argv: list[str]) -> int:
    uid, gid, *groups = (int(x) for x in spec.split(":"))
    os.setgroups(groups)
    os.setgid(gid)
    os.setuid(uid)
    os.execvp(argv[0], argv)
    return 127  # not reached


def lab_launch(
    role: str,
    ids: Mapping[str, tuple[int, int]] | None = None,
    clients_gid: int = LAB_CLIENTS_GID,
) -> list[str]:
    """Inside the broker-edge container (or as root on a broker host, with the peers' real
    ``ids``, role -> (uid, gid)): run as the role's uid and group, in the socket's group."""
    uid, gid = (ids or {}).get(role) or (LAB_UIDS[role], LAB_UIDS[role])
    return [sys.executable, os.path.abspath(__file__), "as", f"{uid}:{gid}:{clients_gid}", "--"]


def relay_launch(ids: tuple[int, int] | None = None) -> list[str]:
    """Inside the broker-edge container (or with the relay user's real ``ids``): run as the
    outbox relay's own uid."""
    uid, gid = ids or (LAB_RELAY_UID, LAB_RELAY_UID)
    return [sys.executable, os.path.abspath(__file__), "as", f"{uid}:{gid}", "--"]


def _ids(spec: str) -> tuple[int, int]:
    """A user name (its uid and primary group) or a bare uid (that uid as its group too)."""
    import pwd

    if spec.isdigit():
        return int(spec), int(spec)
    entry = pwd.getpwnam(spec)
    return entry.pw_uid, entry.pw_gid


def _gid(spec: str) -> int:
    import grp

    return int(spec) if spec.isdigit() else grp.getgrnam(spec).gr_gid


def _ready(args) -> int:
    if not Path(args.socket).is_socket():
        return 1
    try:
        code, _ = http("GET", f"{args.hub}/status.json", {"Host": HUB_HOST})
    except OSError:
        return 1
    return 0 if code == 200 else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="the scenario")
    r.add_argument("--socket", default=LAB_SOCKET)
    r.add_argument("--hub", default=LAB_HUB)
    r.add_argument("--data-root", default=LAB_DATA_ROOT)
    r.add_argument("--json", action="store_true")
    r.add_argument(
        "--events-target",
        default=os.environ.get("LAB_BROKER_EVENTS_TARGET"),
        help="with a bus: the events target file the broker's relay uses (bus-relay step)",
    )
    r.add_argument("--state", default=LAB_STATE, help="the broker's state directory")
    r.add_argument("--stream", default=LAB_EVENTS_STREAM)
    r.add_argument("--subject-prefix", default=LAB_EVENTS_PREFIX)
    # a real broker host (run as root there): the peers' users instead of the lab's fixed uids
    r.add_argument("--peer", action="append", default=[], metavar="ROLE=USER",
                   help="agent, relay (the hub's user) or stranger (an unmapped uid): a user name "
                        "or a bare uid (default: the lab's uids)")  # fmt: skip
    r.add_argument("--clients-group", help="the socket's group (default: the lab's gid)")
    r.add_argument("--relay-user", help="the outbox relay's user (default: the lab's uid)")
    r.add_argument("--hub-host", default=HUB_HOST, help="the hub's public name (Host, Origin)")
    r.add_argument("--approver", default=APPROVER, help="the approver's username at the IdP")
    r.add_argument("--approver-group", default=APPROVER_GROUP)
    r.add_argument("--viewer-group", default=VIEWER_GROUP)
    r.add_argument(
        "--bus-admin", default=LAB_ADMIN, help="the bus user that provisions and reads back"
    )
    r.add_argument("--bus-not-broker", default=LAB_NOT_BROKER,
                   help="a bus user that reads decisions and must not forge one")  # fmt: skip
    r.add_argument("--bus-api-prefix", default=LAB_API_PREFIX,
                   help="where the bus's client accounts import its JetStream calls (role "
                        "events_bus: JS.<account>.API)")  # fmt: skip
    r.add_argument("--bus-not-broker-durable", default=LAB_NOT_BROKER_DURABLE,
                   help="the durable that user acks on in the bus-acl step: on a real bus a "
                        "scratch name, never one a real consumer uses")  # fmt: skip
    h = sub.add_parser("serve-hub", help="write the hub's configuration and run the hub")
    h.add_argument("--dir", required=True)
    h.add_argument("--edge-address", default=os.environ.get("LAB_BROKER_EDGE_ADDRESS"))
    h.add_argument("--socket", default=LAB_SOCKET)
    h.add_argument("--bind", default=LOOPBACK)
    h.add_argument("--port", type=int, default=8099)
    rd = sub.add_parser("ready", help="exit 0 once the socket exists and the hub answers")
    rd.add_argument("--socket", default=LAB_SOCKET)
    rd.add_argument("--hub", default=LAB_HUB)
    rc = sub.add_parser("records", help="one records call of an approval relay, as this user")
    rc.add_argument("--socket", default=LAB_SOCKET)
    rc.add_argument("op", choices=("records-pending", "records-decide"))
    rc.add_argument("issuer")
    rc.add_argument("subject")
    rc.add_argument("fields", help="the call's other fields, a JSON object")
    a = sub.add_parser("as", help="drop to UID:GID[:GROUP...] and exec the command after --")
    a.add_argument("spec")
    a.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args(argv)
    if args.cmd == "as":
        cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
        if not cmd:
            ap.error("as: no command")
        return _as(args.spec, cmd)
    if args.cmd == "ready":
        return _ready(args)
    if args.cmd == "records":
        return _records(args)
    if args.cmd == "serve-hub":
        if not args.edge_address:
            ap.error("serve-hub: --edge-address (or LAB_BROKER_EDGE_ADDRESS) is required")
        directory = Path(args.dir).resolve()
        files = hub_files(directory, edge_address=args.edge_address, socket_path=args.socket)
        cmd = hub_argv((sys.executable, "-m", "homelabnext.cli"), files, bind=args.bind,
                       port=args.port)  # fmt: skip
        os.chdir(directory)  # the agents config's store and access log are relative to it
        os.execvp(cmd[0], cmd)
    ids: dict[str, tuple[int, int]] = {}
    for spec in args.peer:
        role, _, who = spec.partition("=")
        if role not in LAB_UIDS or not who:
            ap.error(f"--peer {spec}: ROLE=USER with ROLE one of {sorted(LAB_UIDS)}")
        ids[role] = _ids(who)
    clients = _gid(args.clients_group) if args.clients_group else LAB_CLIENTS_GID
    setup = Setup(
        socket=Path(args.socket),
        hub=args.hub,
        data_root=Path(args.data_root),
        uids={**LAB_UIDS, **{role: uid for role, (uid, _) in ids.items()}},
        secret=os.environ.get(SECRET_ENV, ""),
        launch=lambda role: lab_launch(role, ids, clients),
        env={**os.environ, "HOME": "/tmp"},
        hub_host=args.hub_host,
        approver=args.approver,
        groups=(args.viewer_group, args.approver_group),
    )
    if args.events_target:
        users = {**LAB_BUS_USERS}
        users[args.bus_admin] = LAB_BUS_USERS[LAB_ADMIN]
        users[args.bus_not_broker] = LAB_BUS_USERS[LAB_NOT_BROKER]
        setup.relay = Relay(
            args.state,
            args.events_target,
            args.stream,
            args.subject_prefix,
            launch=relay_launch(_ids(args.relay_user) if args.relay_user else None),
            admin=args.bus_admin,
            not_broker=args.bus_not_broker,
            not_broker_durable=args.bus_not_broker_durable,
            delete_durable=args.bus_not_broker_durable != LAB_NOT_BROKER_DURABLE,
            bus_users=users,
            api_prefix=args.bus_api_prefix,
        )
    rows = run_scenario(setup)
    ok = [r["step"] for r in rows] == list(steps(setup)) and all(r["ok"] for r in rows)
    if args.json:
        print(json.dumps({"ok": ok, "steps": rows}))
    else:
        for row in rows:
            print(f"{'PASS' if row['ok'] else 'FAIL'} {row['step']:<21} {row['detail']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
