# SPDX-License-Identifier: Apache-2.0
"""What every command repeats and no test of this folder is about, done once: the example
registry is parsed and validated once per content, and the system's certificates are read once.
Both are a large share of a command's time, and the tests run thousands of commands.  A stand-in
server also polls for its stop often, since each case stops its own."""

from __future__ import annotations

import socketserver
import ssl

import pytest

from homelabnext.registry import model
from homelabnext.secretseed import owners

_REGISTRIES: dict[str, tuple[dict, model.Registry]] = {}
_CONTEXTS: list[ssl.SSLContext] = []
_read, _build, _context = model.read_registry_doc, model.build_registry, ssl.create_default_context
_forever = socketserver.BaseServer.serve_forever


def _parsed(text: str) -> dict:
    if text not in _REGISTRIES:  # a refused one raises and is not kept
        doc = _read(text)
        _REGISTRIES[text] = doc, _build(doc)
    return _REGISTRIES[text][0]


def _built(doc: dict) -> model.Registry:
    for kept, registry in _REGISTRIES.values():
        if kept is doc:
            return registry
    return _build(doc)


def _default_context(*args, **kwargs) -> ssl.SSLContext:
    if args or any(kwargs.values()):  # a lab's own CA: read every time
        return _context(*args, **kwargs)
    if not _CONTEXTS:
        _CONTEXTS.append(_context())
    return _CONTEXTS[0]


def _serve(self: socketserver.BaseServer, poll_interval: float = 0.5) -> None:
    """Every case has its own stand-in servers, and stopping one waits out its poll."""
    _forever(self, poll_interval=0.01)


@pytest.fixture(autouse=True)
def _done_once(monkeypatch):
    monkeypatch.setattr(socketserver.BaseServer, "serve_forever", _serve)
    monkeypatch.setattr(ssl, "create_default_context", _default_context)
    for module in (model, owners):
        monkeypatch.setattr(module, "read_registry_doc", _parsed)
        monkeypatch.setattr(module, "build_registry", _built)
