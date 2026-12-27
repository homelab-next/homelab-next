# SPDX-License-Identifier: Apache-2.0
"""The agent board's page (ADR-0067): the packaged files of ``static/board``, each under one fixed
route.  A request's path is only looked up in :data:`ROUTES`; no part of it reaches the disk."""

from __future__ import annotations

from functools import cache
from pathlib import Path

from ..webapp import BACK_CSS
from .board import EVENTS, RUNS

PAGE = "/board"
_DIR = Path(__file__).with_name("static") / "board"
_HTML, _JS = "text/html; charset=utf-8", "text/javascript; charset=utf-8"
_CSS, _TEXT, _FONT = "text/css; charset=utf-8", "text/plain; charset=utf-8", "font/woff2"

_SCRIPTS = [
    "adapter",
    "app",
    "asked",
    "balls",
    "camera",
    "changes",
    "computer",
    "context",
    "diff",
    "documents",
    "draw",
    "engines",
    "engines-words",
    "focus",
    "head",
    "held",
    "input",
    "lab",
    "large",
    "layout",
    "live",
    "machines",
    "markdown",
    "notes",
    "notes-page",
    "notes-plans",
    "notes-side",
    "panels",
    "parts",
    "people",
    "pictures",
    "pieces",
    "racks",
    "replay",
    "report",
    "routes",
    "settings",
    "settings-machine",
    "settings-page",
    "settings-project",
    "skeleton",
    "slots",
    "sort",
    "state",
    "stations",
    "still",
    "testfile",
    "tests",
    "ticker",
    "touch",
    "util",
    "words",
]

#: every file the board has, by its path under static/board
FILES: dict[str, str] = {
    "index.html": _HTML,
    "NOTICE.txt": _TEXT,
    "LICENSE-MIT.txt": _TEXT,
    "LICENSE-APACHE.txt": _TEXT,
    **{f"app/{n}.js": _JS for n in _SCRIPTS},
    **{f"app/lang/{n}.js": _JS for n in ("de", "de-notes", "en", "en-notes")},
    **{f"app/{n}.css": _CSS for n in ("narrow", "notes", "own", "style")},
    **{f"app/fonts/DejaVu{n}.woff2": _FONT for n in ("Sans", "Sans-Bold", "SansMono")},
    "app/fonts/LICENSE-DejaVu.txt": _TEXT,
}
#: route -> file; the page itself answers with and without the trailing slash
ROUTES = {PAGE: "index.html", f"{PAGE}/": "index.html"} | {f"{PAGE}/{f}": f for f in FILES}

#: nothing inline and nothing from anywhere else
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self';"
    " connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)


@cache
def _read(name: str) -> bytes:
    return (_DIR / name).read_bytes()


def handle(route: str) -> tuple[int, str, bytes, dict[str, str]] | None:
    """The page's answer for a route at or under ``/board`` that is not one of the two data
    routes: a packaged file, or ``404``.  None for every other route."""
    if route in (RUNS, EVENTS) or not (route == PAGE or route.startswith(f"{PAGE}/")):
        return None
    name = ROUTES.get(route)
    if name is None:
        return 404, _TEXT, b"not found\n", {}
    body = _read(name)
    if name == "app/own.css":  # the board's frame is its own: the way back to the phone app
        body += BACK_CSS.encode()
    return 200, FILES[name], body, {"Content-Security-Policy": CSP}
