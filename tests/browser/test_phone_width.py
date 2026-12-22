# SPDX-License-Identifier: Apache-2.0
"""No page of the hub is wider than a phone's window (400 px): a wide drawing scrolls inside its own
frame, a table becomes a list of named lines, a long command breaks.

Two tests per page.  One measures the page in headless Chromium (skipped, with a registered reason,
where no browser is installed).  The other needs none and always runs: every table of the page is one
the phone style turns into lines, or stands in a frame that scrolls, as every drawing does."""

from __future__ import annotations

import html.parser
import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml
from test_maps_browser import REGISTRY, VIEWS, _node, _site

from homelabnext.registry.model import load
from homelabnext.state import StateStore
from homelabnext.status import StatusHub, build_status, load_views, sources_from_registry
from homelabnext.status.hud import HudSite
from homelabnext.status.registers import RegistersSite
from homelabnext.status.render import _CSS

T0 = 1_792_540_800.0
SMOKE = Path(__file__).with_name("width_smoke.mjs")
PHONE = 400
MAPS = ("topology", "dataflow", "schedule")
REGISTERS = ("lessons", "runbooks")
PAGES = (*MAPS, *REGISTERS, "home")
#: longer than a phone is wide, with no blank to break at
LONG = "https://node-a.example/" + "a-long-path-without-a-blank/" * 6
STATIONS = (
    "Sensors",
    "SIEM manager",
    "Alert stream",
    "Staging",
    "Lake writer",
    "SOC tables",
    "Cases",
)
LESSON = {
    "id": "LL-001", "title": f"title {LONG}", "date": "2026-10-01", "systems": ["alpha"],
    "recurrences": 1, "status": "open", "symptom": f"symptom <code>{LONG}</code>",
    "contributing_factors": [LONG], "root_cause": LONG, "corrective_action": LONG,
    "preventive_control": f"<code>{LONG}</code>", "verification": LONG,
}  # fmt: skip
RUNBOOK = {
    "id": "RB-001", "name": "Alpha rules", "kind": "app", "systems": ["alpha"], "summary": LONG,
    "when_to_use": LONG, "access": f"`{LONG}`", "verification": LONG, "gotchas": [LONG],
    "checklist": [{"step": f"run `curl {LONG}`", "verify": LONG}], "aids": {"tools": [LONG]},
}  # fmt: skip


@pytest.fixture(scope="module")
def pages(tmp_path_factory) -> dict[str, Path]:
    """Every page as a file, built from the example lab and from words that do not break."""
    tmp = tmp_path_factory.mktemp("phone")
    out = _site(tmp)
    files = {name: out / f"{name}.html" for name in MAPS}
    registry = load(REGISTRY)
    specs = sources_from_registry(registry)
    views = load_views(VIEWS, registry, specs)
    views["hud"]["lines"] = [
        {"id": "seven", "title": "Seven", "stations": [{"title": name} for name in STATIONS]}
    ]
    hub = StatusHub(specs, StateStore(tmp / "state.json", clock=lambda: T0), clock=lambda: T0)
    doc = build_status(hub.snapshot(), views, registry, specs, registers=True)
    regs = tmp / "registers"
    regs.mkdir()
    (regs / "lessons.yml").write_text(yaml.safe_dump({"lessons": [LESSON]}), encoding="utf-8")
    (regs / "runbooks.yml").write_text(yaml.safe_dump({"runbooks": [RUNBOOK]}), encoding="utf-8")
    site = RegistersSite(regs, clock=lambda: T0)
    answers = {name: site.handle(f"/{name}", "", doc) for name in REGISTERS}
    answers["home"] = HudSite(views, specs, clock=lambda: T0).root("", doc, "viewer")
    for name, (code, _type, body, _headers) in answers.items():
        assert code == 200, name
        files[name] = tmp / f"{name}.html"
        files[name].write_bytes(body)
    return files


def measure(page: Path) -> dict:
    """The width of a page, folded and unfolded, and its station names that overlap.  A browser per
    page: shared, its start would count as the suite's fixture setup."""
    node, env = _node()
    run = subprocess.run(
        [node, str(SMOKE), str(page)], env=env, capture_output=True, text=True, timeout=180
    )
    assert run.returncode == 0, run.stderr
    got = json.loads(run.stdout.strip().splitlines()[-1])
    if "skip" in got:
        pytest.skip(got["skip"])
    return got[str(page)]


@pytest.mark.parametrize("name", PAGES)
def test_a_page_is_no_wider_than_a_phone(pages, name):
    got = measure(pages[name])
    assert got["folded"] <= PHONE and got["unfolded"] <= PHONE
    assert got["over"] == []  # and the names of its stations are not drawn over each other


# ---------------------------------------------------------------- without a browser
VOID = {"area", "base", "br", "col", "hr", "img", "input", "link", "meta", "source", "wbr"}
#: classes of the frames that scroll by themselves
FRAMES = {"mapwrap", "tblwrap", "topo-canvas"}


class Wide(html.parser.HTMLParser):
    """Collects the tables and drawings that could push a page wider than the window."""

    def __init__(self) -> None:
        super().__init__()
        self.open: list[tuple[str, set[str]]] = []
        self.found: list[str] = []
        self.tables = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        classes = set((a.get("class") or "").split())
        framed = any(c & FRAMES for _, c in self.open)
        lines = any(t == "table" and "maptable" in c for t, c in self.open)
        if tag == "table":
            self.tables += 1
            if not framed and "maptable" not in classes:
                self.found.append("a table with no frame and no phone style")
        elif tag == "td" and lines and not framed and "data-h" not in a:
            self.found.append("a cell that does not name its column")
        elif (
            tag == "svg"
            and not framed
            and int(re.sub(r"\D.*", "", a.get("width") or "0") or 0) > PHONE
        ):
            self.found.append(f"a drawing {a['width']} wide with no frame")
        if tag not in VOID:
            self.open.append((tag, classes))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID:
            self.open.pop()

    def handle_endtag(self, tag):
        while self.open and self.open.pop()[0] != tag:
            pass


def wide(page: str) -> Wide:
    parser = Wide()
    parser.feed(re.sub(r"<(style|script)\b.*?</\1>", "", page, flags=re.S))
    return parser


@pytest.mark.parametrize("name", PAGES)
def test_everything_wide_on_a_page_has_a_frame_or_a_phone_style(pages, name):
    page = pages[name].read_text(encoding="utf-8")
    assert _CSS in page and 'name="viewport"' in page
    got = wide(page)
    assert got.found == []
    assert got.tables or name not in MAPS  # the map pages do have tables: the test sees them


@pytest.mark.parametrize(
    "page, why",
    [
        ("<table><tr><td>x</td></tr></table>", "a table with no frame and no phone style"),
        ('<table class="maptable"><tr><td>x</td></tr></table>', "a cell that does not name its column"),
        ('<svg class="map" width="880" height="9"></svg>', "a drawing 880 wide with no frame"),
        ('<div class="mapwrap"><p>x</p></div><svg width="880"></svg>', "a drawing 880 wide with no frame"),
    ],
)  # fmt: skip
def test_the_check_without_a_browser_finds_what_is_too_wide(page, why):
    assert wide(page).found == [why]


def test_the_phone_style_does_what_the_check_relies_on():
    phone = "".join(_CSS.split("@media (max-width:40rem){")[1:])
    assert ".maptable td{display:block}" in phone and ".maptable thead{display:none}" in phone
    assert ".stn{flex:1 0 24%}" in phone and ".track{flex-wrap:wrap" in phone
    assert "min-width:0;overflow-wrap:break-word}" in _CSS  # main: a long word breaks
    for frame in ("mapwrap", "tblwrap"):
        assert f".{frame}{{overflow-x:auto" in _CSS
