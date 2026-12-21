# SPDX-License-Identifier: Apache-2.0
"""``hnx parley --config FILE [--check]``: the typed-question page of PARLEY (ADR-0059 step 2)."""

from __future__ import annotations

import sys

from homelabnext._mcp_serve import serve_until_stopped
from homelabnext.parley.dispatch import StartError
from homelabnext.parley.llm import ModelUnavailable
from homelabnext.parley.page import make_server
from homelabnext.parley.service import build, build_speech
from homelabnext.parley.settings import SettingsError, load_settings
from homelabnext.parley.stt import HttpTranscriber, TranscriberUnavailable
from homelabnext.registry import RegistryError, Resolver
from homelabnext.registry import load as load_registry

__all__ = ["main"]

LABEL = "hnx parley"


def main(argv: list[str]) -> int:
    """``hnx parley --config FILE [--registry FILE] [--check]``: serve the page on the settings'
    loopback address until stopped, or with ``--check`` start the same way (servers read, every grant verified,
    the model service resolved, the key file read, the speech-to-text service (when named) asked for its /health, and the broker asked which actions it grants,
    nothing sent) and exit. Exit 0, 2 on usage, settings or a
    refused start, 100 when ``--check`` could not finish."""
    if {"-h", "--help"} & set(argv):
        print(main.__doc__)
        return 0
    args = list(argv)
    checking = "--check" in args
    if checking:
        args.remove("--check")
    match args:
        case ["--config", config]:
            registry = None
        case ["--config", config, "--registry", registry]:
            pass
        case _:
            print(f"usage: {LABEL} --config FILE [--registry FILE] [--check]", file=sys.stderr)
            return 2
    try:
        settings = load_settings(config)
        # with no registry only the override variable HNX_ENDPOINT_<SERVICE> can answer
        resolver = Resolver(load_registry(registry)) if registry else Resolver(domain="invalid")
        parley = build(settings, resolver)
    except (SettingsError, StartError, RegistryError) as exc:
        print(f"{LABEL}: {exc}", file=sys.stderr)
        return 2
    except ModelUnavailable as exc:
        print(f"{LABEL}: {exc}", file=sys.stderr)
        return 100
    if checking:
        transcriber = build_speech(settings, resolver)[1]
        if isinstance(transcriber, HttpTranscriber):  # the speech-to-text service answers /health
            try:
                transcriber.check()
            except TranscriberUnavailable as exc:
                print(f"{LABEL}: {exc}", file=sys.stderr)
                return 100
        print(
            f"{LABEL}: ok ({len(parley.tool_names)} tools granted, "
            f"broker notify.post: {parley.delivery_state()})"
        )
        return 0
    synth, transcriber = build_speech(settings, resolver)
    server = make_server(settings, parley, synthesizer=synth, transcriber=transcriber)
    return serve_until_stopped(server, LABEL, "/")
