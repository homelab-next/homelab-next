# SPDX-License-Identifier: Apache-2.0
"""The hub as an installable web app: the manifest, its icons and what a signed-in page adds to
``<head>`` for them.  The app the icon opens is :mod:`homelabnext.status.appshell`.

The files are packaged in ``static/`` and hold no lab data; their routes are withheld all the
same, like the maps' script (:data:`~homelabnext.status.views.WITHHELD_ROUTES`), so the manifest
link carries ``crossorigin="use-credentials"``: without it a browser asks with no cookie.  The
icons are ``docs/brand/mark-dark.svg`` on ``#09090b`` (the maskable one keeps the mark inside the
middle 80 percent); the touch icon is a copy of ``docs/brand/apple-touch-icon.png``.  ``id`` is
``/app`` on every hub, so an installed app stays the same one when its hub gains the page at
``/app``; ``start_url`` is that page where the hub has it, else its home page.

What the app is called, and what it says when it cannot reach the hub, is the site's own
(:class:`AppNames`, the ``app`` block of ``views.yml``); without it the words here name no lab."""

from __future__ import annotations

import json
import re
from functools import cache
from pathlib import Path
from typing import Any, NamedTuple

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


class AppNames(NamedTuple):
    """What this hub's app is called.  ``short_name`` stands under the icon; ``reach_hint`` is said
    by a phone that gets no answer, so the phone keeps it with the app's page."""

    name: str = "Lab hub"
    short_name: str = "Hub"
    reach_hint: str = (
        "This hub may answer only in its own network. Check the connection or turn on the VPN, "
        "then try again."
    )

    @classmethod
    def of(cls, views: Any) -> AppNames:
        """From checked views (``views.yml``); what they leave out keeps its neutral words."""
        return cls(**((views or {}).get("app") or {}))


#: the ``<head>`` of a signed-in page: fixed text, never built from data
HEAD = (
    f'<link rel="manifest" href="{MANIFEST_ROUTE}" crossorigin="use-credentials">'
    '<link rel="icon" type="image/png" sizes="192x192" href="/static/icon-192.png">'
    f'<link rel="apple-touch-icon" href="/static/{_APPLE}">'
    f'<meta name="theme-color" content="{THEME}">'
    '<meta name="mobile-web-app-capable" content="yes">'
    '<meta name="apple-mobile-web-app-capable" content="yes">'
    '<meta name="apple-mobile-web-app-status-bar-style" content="black">'
)

#: the way from a page of the website back to the phone app.  An installed app has no browser bar,
#: so without it a page reached from the app has no way home
BACK_LINK = '<a class="backapp" href="/app">Back to the app</a>'
#: its style, part of the hub's stylesheet (so of its hash) and of the agent board's own.  Shown in
#: an installed app and in a narrow window, fixed at the top; what else is pinned there moves down
BACK_CSS = """
.backapp{display:none}
@media (display-mode:standalone),(display-mode:fullscreen),(display-mode:minimal-ui),(max-width:700px){
body:has(>.backapp){--backh:calc(44px + env(safe-area-inset-top,0px));padding-top:var(--backh)}
html:has(>body>.backapp){scroll-padding-top:calc(44px + env(safe-area-inset-top,0px))}
body>.backapp{display:flex;align-items:center;position:fixed;top:0;left:0;right:0;z-index:400;
height:var(--backh);padding:env(safe-area-inset-top,0px) 1rem 0;background:var(--panel,#0e0e11);
color:var(--ink,#fafafa);border-bottom:1px solid var(--line,#27272a);
font:600 15px/1.2 system-ui,sans-serif;text-decoration:underline}
body:has(>.backapp) .hx-bar{top:var(--backh)}
body:has(>.backapp) #detail-panel{top:var(--backh);height:calc(100% - var(--backh))}
body:has(>.backapp) #picture{top:var(--backh)}
@media (max-width:1000px){body:has(>.backapp) #large{top:var(--backh)}}
}
"""
_BODY = re.compile(rb"<body[^>]*>")


def way_back(page: bytes) -> bytes:
    """``page`` with :data:`BACK_LINK` first in its body, when it is a signed-in page (it links
    the manifest, :data:`HEAD`); else as it is.  For a hub that serves the phone app: the caller
    knows that."""
    if HEAD.encode() not in page:
        return page
    return _BODY.sub(lambda m: m[0] + BACK_LINK.encode(), page, count=1)


def manifest(app: bool = False, names: AppNames | None = None) -> bytes:
    """``app``: whether this hub serves the phone app's page."""
    names = names or AppNames()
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
        "name": names.name,
        "short_name": names.short_name,
        "background_color": THEME,
        "theme_color": THEME,
        "icons": icons,
    }
    return (json.dumps(doc, indent=2) + "\n").encode("utf-8")


@cache
def _png(name: str) -> bytes:
    return (STATIC / name).read_bytes()


def response(
    route: str, *, app: bool = False, names: AppNames | None = None
) -> tuple[int, str, bytes] | None:
    """``(200, content type, body)`` for one of :data:`ROUTES`, else None.  The caller has
    already judged the request at the front door.  ``app``, ``names``: as :func:`manifest`."""
    if route == MANIFEST_ROUTE:
        return 200, MANIFEST_TYPE, manifest(app, names)
    name = _PNG_ROUTES.get(route)
    return None if name is None else (200, "image/png", _png(name))


def page_csp(csp: str, ctype: str, body: bytes) -> str:
    """``csp``, plus ``manifest-src 'self'`` when the reply is a page that links the manifest.
    Every other reply keeps its policy as it is.  (``img-src 'self'``, which the icons need, is in
    every page policy already.)  The phone app's own policy names it already."""
    if "manifest-src" not in csp and ctype.startswith("text/html") and HEAD.encode() in body:
        return f"{csp}; manifest-src 'self'"
    return csp
