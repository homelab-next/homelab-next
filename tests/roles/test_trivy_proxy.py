# SPDX-License-Identifier: Apache-2.0
"""The release-package install honours ``trivy_http_proxy`` for the fetch only; the sha256 is kept, so
a proxy that corrupts or swaps the download still fails the install (the fetch is not weaker through
a proxy). A guest whose firewall forbids direct egress can set the proxy to the lab's update-relay
and run the control the same way an unproxied guest does."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "ansible" / "roles" / "trivy"
DEFAULTS = ROLE / "defaults" / "main.yml"
INSTALL = ROLE / "tasks" / "install.yml"
VALIDATE = ROLE / "tasks" / "validate.yml"
SPECS = ROLE / "meta" / "argument_specs.yml"


@pytest.mark.static
def test_default_is_empty_meaning_direct():
    text = DEFAULTS.read_text(encoding="utf-8")
    m = re.search(r"^trivy_http_proxy:\s*\"\"$", text, re.M)
    assert m, "defaults/main.yml must define trivy_http_proxy with an empty default"


@pytest.mark.static
def test_install_task_sets_http_and_https_from_the_var():
    text = INSTALL.read_text(encoding="utf-8")
    # The environment keys are set on the get_url task that downloads the release .deb.
    block = re.search(
        r"ansible\.builtin\.get_url:.*?environment:\s*\n"
        r"\s*http_proxy:\s*\"\{\{\s*trivy_http_proxy\s*\}\}\"\s*\n"
        r"\s*https_proxy:\s*\"\{\{\s*trivy_http_proxy\s*\}\}\"",
        text,
        re.S,
    )
    assert block, "install.yml must set http_proxy/https_proxy from trivy_http_proxy on get_url"
    # The pin is the sha256; make sure the task still carries one.
    assert re.search(r"checksum:\s*\"sha256:", text), "the release fetch must still check sha256"


@pytest.mark.static
def test_validate_accepts_only_an_empty_or_a_bare_proxy_url():
    text = VALIDATE.read_text(encoding="utf-8")
    pattern = re.search(
        r"trivy_http_proxy\s*==\s*''[^\n]*or[^\n]*trivy_http_proxy\s*is\s*match\('\^https\?://",
        text,
    )
    assert pattern, "validate.yml must refuse anything but '' or a plain http(s) URL for the proxy"


@pytest.mark.static
def test_argument_specs_declares_the_option():
    text = SPECS.read_text(encoding="utf-8")
    assert re.search(r"trivy_http_proxy:\s*&http_proxy", text), (
        "argument_specs.yml must declare trivy_http_proxy as a main option"
    )
    # And re-use it under `config` (the only other entry point that also writes it to the unit env).
    assert re.search(r"trivy_http_proxy:\s*\*http_proxy", text), (
        "argument_specs.yml config entry must reference the trivy_http_proxy anchor"
    )
