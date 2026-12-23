# SPDX-License-Identifier: Apache-2.0
"""The hub as an installable web app: the manifest, its icons and what a signed-in page adds to
``<head>`` for them.  The app the icon opens is :mod:`homelabnext.status.appshell`.

The files are packaged in ``static/`` and hold no lab data; their routes are withheld all the
same, like the maps' script (:data:`~homelabnext.status.views.WITHHELD_ROUTES`), so the manifest
link carries ``crossorigin="use-credentials"``: without it a browser asks with no cookie.  The
icons are ``docs/brand/mark-dark.svg`` on ``#09090b`` (the maskable one keeps the mark inside the
middle 80 percent); the touch icon is a copy of ``docs/brand/apple-touch-icon.png``.  ``id`` is
``/app`` on every hub, so an installed app stays the same one when its hub gains the page at
``/app``; ``start_url`` is that page where the hub has it, else its home page."""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path

STATIC = Path(__file__).with_name("static")
MANIFEST_ROUTE = "/manifest.webmanifest"
MANIFEST_TYPE = "application/manifest+json"
THEME = "#09090b"
_APPLE = "apple-touch-icon.png"
#: (file in ``static/``, edge in pixels, ``purpose`` or None), in the manifest's order
_ICONS = (
    ("icon-192.png", 192, None),
    ("icon-512.png", 512, None),
    ("icon-maskable-512.png", 512, "maskable"),
)
_PNG_ROUTES = {f"/static/{name}": name for name in (*(i[0] for i in _ICONS), _APPLE)}
ROUTES = (MANIFEST_ROUTE, *_PNG_ROUTES)

#: the ``<head>`` of a signed-in page: fixed text, never built from data
HEAD = (
    f'<link rel="manifest" href="{MANIFEST_ROUTE}" crossorigin="use-credentials">'
    '<link rel="icon" type="image/png" sizes="192x192" href="/static/icon-192.png">'
    f'<link rel="apple-touch-icon" href="/static/{_APPLE}">'
    f'<meta name="theme-color" content="{THEME}">'
    '<meta name="mobile-web-app-capable" content="yes">'
    '<meta name="apple-mobile-web-app-capable" content="yes">'
    '<meta name="apple-mobile-web-app-status-bar-style" content="black">'
    '<meta name="apple-mobile-web-app-title" content="Hub">'
)


def manifest(app: bool = False) -> bytes:
    """``app``: whether this hub serves the phone app's page."""
    icons = [
        {"src": f"/static/{name}", "sizes": f"{size}x{size}", "type": "image/png"}
        | ({"purpose": purpose} if purpose else {})
        for name, size, purpose in _ICONS
    ]
    doc = {
        "id": "/app",
        "start_url": "/app" if app else "/",
        "scope": "/",
        "display": "standalone",
        "name": "Lab hub",
        "short_name": "Hub",
        "background_color": THEME,
        "theme_color": THEME,
        "icons": icons,
    }
    return (json.dumps(doc, indent=2) + "\n").encode("utf-8")


@cache
def _png(name: str) -> bytes:
    return (STATIC / name).read_bytes()


def response(route: str, *, app: bool = False) -> tuple[int, str, bytes] | None:
    """``(200, content type, body)`` for one of :data:`ROUTES`, else None.  The caller has
    already judged the request at the front door.  ``app``: as :func:`manifest`."""
    if route == MANIFEST_ROUTE:
        return 200, MANIFEST_TYPE, manifest(app)
    name = _PNG_ROUTES.get(route)
    return None if name is None else (200, "image/png", _png(name))


def page_csp(csp: str, ctype: str, body: bytes) -> str:
    """``csp``, plus ``manifest-src 'self'`` when the reply is a page that links the manifest.
    Every other reply keeps its policy as it is.  (``img-src 'self'``, which the icons need, is in
    every page policy already.)  The phone app's own policy names it already."""
    if "manifest-src" not in csp and ctype.startswith("text/html") and HEAD.encode() in body:
        return f"{csp}; manifest-src 'self'"
    return csp
