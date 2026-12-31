# SPDX-License-Identifier: Apache-2.0
"""The hosts whose results SearXNG drops (modules/searxng, the ``hostnames`` plugin): a result
without a host always, and the site's list; a pattern that would drop everything is refused."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import pytest
import yaml

from tests.modules.test_searxng_engines import ROLE, settings


def dropped(url, **over):
    # as the plugin does it: each pattern searched in the address's host and port
    netloc = urlparse(url).netloc
    return any(re.search(p, netloc) for p in settings(**over)["hostnames"]["remove"])


@pytest.mark.parametrize(
    "url",
    ["http:///go/v2/x", "/go/v2/x", "http://:80/x", "http://user@/x", "http://user:pw@:8080/x"],
)
def test_an_address_without_a_host_is_dropped(url):
    assert dropped(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://example.org/a",
        "https://host.test:8080/a",  # no-raw-endpoint: allow a reserved name, the port case
        "http://user@example.org/a",
    ],
)
def test_an_address_with_a_host_is_kept(url):
    assert not dropped(url)


def test_the_site_adds_hosts():
    over = {"searxng_hostnames_remove": [r"(^|\.)example\.com$"]}
    assert dropped("https://www.example.com/a", **over)
    assert dropped("http:///go/v2/x", **over)
    assert not dropped("https://example.org/a", **over)


def test_the_plugins_list_is_left_to_the_product():
    # a plugins key in the user's file replaces the product's whole list
    assert "plugins" not in settings()


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    "patterns,ok",
    [
        ([], True),
        ([r"(^|\.)example\.com$", r"\.test$"], True),
        ([""], False),
        ([".*"], False),
        ([".+"], False),
        (["("], False),
        ([5], False),
        (r"example\.com", False),
    ],
)
def test_the_sites_list_is_validated(tmp_path, patterns, ok):
    tasks = yaml.safe_load((ROLE / "tasks" / "validate.yml").read_text())
    play = [
        {
            "hosts": "localhost",
            "gather_facts": False,
            "vars": {"searxng_hostnames_remove": patterns},
            "tasks": [t for t in tasks if t["name"] == "Validate the hosts to drop"],
        }
    ]
    book = Path(tmp_path) / "play.yml"
    book.write_text(yaml.safe_dump(play))
    run = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-c", "local", str(book)],
        capture_output=True,
        text=True,
    )
    assert (run.returncode == 0) is ok, run.stdout + run.stderr
    if not ok:
        assert "searxng_hostnames_remove must be" in run.stdout
