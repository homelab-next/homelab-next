# SPDX-License-Identifier: Apache-2.0
"""Wiring: the settings, the registry's answer for the model, the servers and the dispatcher."""

from __future__ import annotations

from collections.abc import Callable, Mapping

from homelabnext.notify.senders import NtfySender
from homelabnext.parley.agent import Parley
from homelabnext.parley.delivery import Delivery
from homelabnext.parley.dispatch import Dispatcher, StartError
from homelabnext.parley.gate import Gate, GatedSpeech, Speaker
from homelabnext.parley.llm import ModelClient, resolve_model_url
from homelabnext.parley.mcp_client import HttpMcpClient, McpClient
from homelabnext.parley.record import RecordWriter
from homelabnext.parley.reducers import REDUCERS, Reducer
from homelabnext.parley.settings import Settings, read_api_key, read_ntfy_token
from homelabnext.registry import Resolver

__all__ = ["CASE_TOOLS_OFF", "build"]

CASE_TOOLS_OFF = (
    "Case tools are off: the model endpoint is not declared red, and case text may go only to one "
    "that is."
)


def build(
    settings: Settings,
    resolver: Resolver,
    writer: RecordWriter | None = None,
    *,
    reducers: Mapping[str, Reducer] = REDUCERS,
    make_client: Callable[..., McpClient] = HttpMcpClient,
    speaker: Speaker | None = None,
) -> Parley:
    """A started :class:`Parley`; raises ``StartError`` (a grant that is missing, not ``read``, has
    no reducer or open arguments), ``SettingsError`` (the key file) or ``ModelUnavailable`` (the
    model service does not resolve). Servers whose tools return case text are not used unless the
    model endpoint is declared ``red`` (ADR-0059 decision 6); the page says so."""
    writer = writer or RecordWriter()
    lim = settings.limits
    notes: tuple[str, ...] = ()
    grants = {}
    for g in settings.servers:
        if g.case_text and settings.llm.tlp_ceiling != "red":
            notes += (CASE_TOOLS_OFF,)
            continue
        grants[g.name] = g
    clients = {
        n: make_client(g.url, max_bytes=lim.max_result_bytes, timeout_s=lim.tool_timeout_s)
        for n, g in grants.items()
    }
    dispatcher = Dispatcher(clients, grants, reducers, writer, lim)
    tools = dispatcher.start()
    delivery = _delivery(settings, resolver)
    model = ModelClient(
        resolve_model_url(settings.llm.service, resolver),
        settings.llm.model,
        read_api_key(settings),
        max_bytes=lim.max_result_bytes,
    )
    speech = GatedSpeech(speaker) if speaker is not None else None
    return Parley(
        model, dispatcher, tools, writer, lim, settings.user, notes,
        gate=Gate(lim.max_spoken_words), delivery=delivery, speech=speech,
    )  # fmt: skip


def _delivery(settings: Settings, resolver: Resolver) -> Delivery:
    """The operator's one ntfy topic, resolved now (no request is made): its server comes from the
    registry row named by ``ntfy.service``; no topic in the settings means the page only."""
    cfg = settings.ntfy
    if cfg is None:
        return Delivery(None, None)
    token = read_ntfy_token(settings)
    sender = NtfySender(
        default_topic=cfg.topic, resolver=resolver, capability=cfg.service,
        auth=(lambda: f"Bearer {token}") if token else None,
    )  # fmt: skip
    try:
        sender.base_url()
    except Exception:
        raise StartError(f"the ntfy service {cfg.service} does not resolve") from None
    return Delivery(sender, cfg.topic)
