# SPDX-License-Identifier: Apache-2.0
"""Wiring: the settings, the registry's answer for the model, the servers and the dispatcher."""

from __future__ import annotations

from collections.abc import Callable, Mapping

from homelabnext.broker.client import BrokerClient
from homelabnext.parley import approvals
from homelabnext.parley.agent import Parley
from homelabnext.parley.delivery import Delivery
from homelabnext.parley.dispatch import Dispatcher
from homelabnext.parley.gate import Gate, GatedSpeech, Speaker
from homelabnext.parley.llm import ModelClient, ModelUnavailable, resolve_model_url
from homelabnext.parley.mcp_client import HttpMcpClient, McpClient
from homelabnext.parley.pronunciation import RespellingSynthesizer
from homelabnext.parley.record import RecordWriter
from homelabnext.parley.reducers import REDUCERS, Reducer
from homelabnext.parley.settings import ServerGrant, Settings, read_api_key
from homelabnext.parley.speech import HttpSynthesizer, Synthesizer, service_url
from homelabnext.parley.stt import (
    FasterWhisperTranscriber,
    HttpTranscriber,
    Transcriber,
    TranscriberUnavailable,
)
from homelabnext.registry import Resolver

__all__ = ["CASE_TOOLS_OFF", "build", "build_speech", "stt_service_url"]

BROKER_TIMEOUT_S = 10.0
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
    make_approvals: Callable[..., McpClient] = approvals.BrokerApprovals,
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
    clients: dict[str, McpClient] = {
        n: make_client(g.url, max_bytes=lim.max_result_bytes, timeout_s=lim.tool_timeout_s)
        for n, g in grants.items()
    }
    if settings.approvals is not None:  # the broker's read-only list, by PARLEY's own socket
        grants[approvals.SERVER] = ServerGrant(approvals.SERVER, "", (approvals.TOOL,))
        clients[approvals.SERVER] = make_approvals(
            settings.approvals.broker_socket, proposal_actions=settings.approvals.proposal_actions
        )
    dispatcher = Dispatcher(clients, grants, reducers, writer, lim)
    tools = dispatcher.start()
    delivery = _delivery(settings)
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


def build_speech(
    settings: Settings, resolver: Resolver
) -> tuple[Synthesizer | None, Transcriber | None]:
    """The speech service (named by its registry row ``tts.service``, asked for its address at each
    sentence; no other voice exists) and the speech-to-text engine (the service ``stt.service``, or
    the local one when only the weights are set), each ``None`` when its
    settings are absent. Nothing is loaded or called here."""
    tts = settings.tts
    synth: Synthesizer | None = None
    if tts.service:
        name = tts.service
        synth = HttpSynthesizer(lambda: service_url(name, resolver), timeout_s=tts.timeout_s)
        if (
            not settings.pronunciation.empty
        ):  # the site's respellings: the voice only, never the screen
            synth = RespellingSynthesizer(synth, settings.pronunciation)
    return synth, _transcriber(settings, resolver)


def stt_service_url(service: str, resolver: Resolver) -> str:
    """The registry row's address for the speech-to-text service (the voice's twin)."""
    try:
        return resolve_model_url(service, resolver)
    except ModelUnavailable:
        raise TranscriberUnavailable("the speech-to-text service does not resolve") from None


def _transcriber(settings: Settings, resolver: Resolver) -> Transcriber | None:
    """The speech-to-text service by its registry row (``stt.service``, asked for its address at
    each window) when named; otherwise the in-process engine; ``None`` with no ``stt`` settings."""
    stt = settings.stt
    if stt is None:
        return None
    if stt.service:
        name = stt.service
        return HttpTranscriber(lambda: stt_service_url(name, resolver), timeout_s=stt.timeout_s)
    return FasterWhisperTranscriber(stt)


def _delivery(settings: Settings) -> Delivery:
    """The details go through the broker's ``notify.post`` (no request is made here); no ``notify``
    in the settings means the page only."""
    cfg = settings.notify
    if cfg is None:
        return Delivery(None, None)
    return Delivery(BrokerClient(cfg.broker_socket, timeout_s=BROKER_TIMEOUT_S), cfg.channel)
