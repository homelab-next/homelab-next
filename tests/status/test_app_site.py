# SPDX-License-Identifier: Apache-2.0
"""What the phone app is called and which parts it has: from ``views.yml``, or words that name no lab
(docs/status.md, "The phone app")."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path

import pytest
import yaml
from test_app import Rig

from homelabnext.status import appshell, cli, serve, webapp
from homelabnext.status.app import BRIEF, NOT_CONNECTED, PROJECTS, REQUESTS, SITE
from homelabnext.status.webapp import AppNames

ROOT = Path(__file__).resolve().parents[2]
ORCHARD = AppNames("Orchard hub", "Orchard", 'Turn on the orchard\'s VPN & try "again".')
HOSTILE = AppNames('"><script>x</script>', "{{name}}", "{{features}} <b>'")


@pytest.fixture
def rig(tmp_path):
    rigs = []

    def start(**kw):
        rigs.append(Rig(tmp_path, **kw))
        return rigs[-1]

    yield start
    for r in rigs:
        r.close()


def said(page: bytes) -> dict[str, str]:
    """The page's own words for its hub, as a browser reads them."""
    text = page.decode()
    metas = re.findall(r'<meta name="([a-z-]+)" content="([^"]*)">', text)
    return {"title": re.search(r"<title>(.*?)</title>", text).group(1), **dict(metas)}


def test_without_words_of_its_own_the_hub_names_no_lab(rig):
    r = rig()
    doc = r.get(SITE)
    assert {k: doc[k] for k in AppNames._fields} == AppNames()._asdict()
    assert (doc["why"], doc["api"], doc["features"]) == (None, 1, ["requests", "brief", "projects"])
    page = said(r.raw("/app")[2])
    assert page["title"] == page["application-name"] == "Lab hub"
    assert (
        page["apple-mobile-web-app-title"] == "Hub"
        and page["hub-features"] == "requests brief projects"
    )


def test_the_hubs_words_stand_in_the_page_the_manifest_and_the_answer(rig):
    r = rig(names=ORCHARD)
    page = {k: html.unescape(v) for k, v in said(r.raw("/app")[2]).items()}
    assert page["title"] == page["application-name"] == "Orchard hub"
    assert page["apple-mobile-web-app-title"] == "Orchard"
    assert page["hub-reach-hint"] == ORCHARD.reach_hint
    doc = json.loads(r.raw(webapp.MANIFEST_ROUTE)[2])
    assert (doc["name"], doc["short_name"], doc["id"]) == ("Orchard hub", "Orchard", "/app")
    assert {k: r.get(SITE)[k] for k in AppNames._fields} == ORCHARD._asdict()


def test_another_name_is_another_version_and_the_worker_can_keep_the_page(rig):
    """The worker checks the page against the hash the hub wrote into it: both from one page."""
    workers = set()
    for kw in ({}, {"names": ORCHARD}, {"without": ("brief",)}):
        r = rig(**kw)
        worker = r.raw(appshell.WORKER)[2].decode()
        assert appshell._pin(r.raw("/app")[2]) in worker
        workers.add(re.match(r'const VERSION = "([0-9a-f]{16})"', worker).group(1))
    assert len(workers) == 3


def test_a_word_is_never_markup_and_never_a_place_for_another(rig):
    page = rig(names=HOSTILE).raw("/app")[2].decode()
    assert page.count("<script") == 1 and "<b>" not in page
    assert html.unescape(said(page.encode())["application-name"]) == HOSTILE.name


@pytest.mark.parametrize(
    ("without", "features", "route"),
    [
        (("approvals",), ["brief", "projects"], REQUESTS),
        (("brief",), ["requests", "projects"], BRIEF),
        (("registers",), ["requests", "brief"], PROJECTS),
    ],
)
def test_a_part_this_hub_does_not_have_is_not_listed(rig, without, features, route):
    r = rig(without=without)
    assert r.get(SITE)["features"] == features
    assert said(r.raw("/app")[2])["hub-features"] == " ".join(features)
    assert r.get(route, code=404)["why"] == NOT_CONNECTED


def test_a_refusal_does_not_say_whose_hub_it_is(rig):
    r = rig(names=ORCHARD)
    for path in ("/app", SITE, webapp.MANIFEST_ROUTE, "/app/sw.js"):
        code, _, body = r.raw(path, {})
        assert code == 403 and b"rchard" not in body, path
    bare = rig(names=ORCHARD, app=False)
    assert b"rchard" not in bare.raw("/app")[2] + bare.raw(webapp.MANIFEST_ROUTE, {})[2]


def test_a_hub_without_the_phone_app_is_installed_under_its_own_name_too(rig):
    doc = json.loads(rig(names=ORCHARD, app=False).raw(webapp.MANIFEST_ROUTE)[2])
    assert (doc["name"], doc["short_name"], doc["start_url"]) == ("Orchard hub", "Orchard", "/")


def test_the_example_lab_has_words_of_its_own():
    views = yaml.safe_load((ROOT / "examples/status/views.yml").read_text(encoding="utf-8"))
    assert all(a != b for a, b in zip(AppNames.of(views), AppNames(), strict=True))
    assert AppNames.of({"app": {"short_name": "X"}}) == AppNames()._replace(short_name="X")
    assert AppNames.of({}) == AppNames.of(None) == AppNames()


def test_the_command_gives_the_words_of_views_yml_to_the_server(tmp_path, monkeypatch):
    seen = {}

    def capture(_document, **kw):
        seen.update(kw)
        raise ValueError("captured")  # stop before binding: main() answers 2

    monkeypatch.setattr(serve, "make_server", capture)
    examples, state = ROOT / "examples", str(tmp_path / "state.json")
    said = ["--registry", str(examples / "services.yml"), "--state", state]
    assert cli.main(["serve", "--views", str(examples / "status" / "views.yml"), *said]) == 2
    assert seen["app_names"].name == "Example lab hub"
