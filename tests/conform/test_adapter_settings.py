# SPDX-License-Identifier: Apache-2.0
"""A target file's ``config`` reaches the adapter it names.  The harness calls ``factory(**config)``
(``homelabnext/conform/target.py``); thirteen adapters took one mapping only, so any setting in a
target file raised ``TypeError``, and one of them has settings it cannot do without."""

from __future__ import annotations

import importlib
import inspect
import pkgutil
import ssl
from types import SimpleNamespace

import pytest

import homelabnext.conform.adapters as adapters
from homelabnext.conform.adapters._env import AdapterConfigError, settings_of

FACTORIES = {
    m.name: make
    for m in pkgutil.iter_modules(adapters.__path__)
    if not m.name.startswith("_")
    and (make := getattr(importlib.import_module(f"{adapters.__name__}.{m.name}"), "make", None))
}
#: what the harness hands every factory besides the site's settings
HARNESS = {"config", "resolver", "domain"}
MAPPING = {n for n, f in FACTORIES.items() if "settings_of(" in inspect.getsource(f)}


def test_every_factory_takes_its_settings_as_keywords():
    assert len(FACTORIES) > 20 and len(MAPPING) == 13
    closed = [
        name
        for name, make in FACTORIES.items()
        if not any(
            p.kind is p.VAR_KEYWORD or p.name not in HARNESS
            for p in inspect.signature(make).parameters.values()
        )
    ]
    assert closed == []


@pytest.mark.parametrize("name", sorted(MAPPING))
def test_a_setting_arrives_either_way_and_a_misspelt_one_is_refused(name, monkeypatch):
    slot = name.replace("_", "-")
    address = "tcp" if slot == "network-sensor" else "https"
    monkeypatch.setenv(f"HNX_ENDPOINT_{name.upper()}", f"{address}://{slot}.example.com:8443")
    need = (
        {"ca_file": "/etc/x.pem", "server_name": "x.example.com"} if name == "graph_store" else {}
    )
    # that one loads the certificate when it is made; whether it can is not the question here
    monkeypatch.setattr(ssl, "create_default_context", lambda **_: SimpleNamespace(verify_flags=0))
    make = FACTORIES[name]
    for probe in (make(timeout=3, **need), make({"timeout": 3, **need})):
        assert 3.0 in vars(probe).values(), vars(probe)
    with pytest.raises(AdapterConfigError, match=f"{slot}: unknown setting.s. timout"):
        make(timout=3, **need)


def test_a_keyword_wins_over_the_mapping():
    got = settings_of("x", {"timeout": 1, "ca": "a"}, {"timeout": 2}, "timeout", "ca")
    assert got == {"timeout": 2, "ca": "a"}
