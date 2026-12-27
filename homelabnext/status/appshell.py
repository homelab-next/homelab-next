# SPDX-License-Identifier: Apache-2.0
"""The phone app's page: one shell without data, its script, its stylesheet and its service worker
(docs/status.md, "The phone app").

The files are packaged in ``static/app/`` and hold nothing of the lab; the script asks the
routes of :mod:`homelabnext.status.app` for what it shows.  Three things the page says of its hub,
because the phone needs them before and without an answer: the app's names, what to do when the hub
cannot be reached, and which parts this hub has (:func:`page`).  Every address below ``/app`` is
withheld (:data:`homelabnext.status.views.APP_ROUTES`), these files included:

==========================  ======================================================================
:data:`PAGES`               the shell (``app.html``), the same bytes at every address; the script
                            reads the address and draws that view
any other ``/app/...``      the shell too, with ``404``: the script says that there is no such page
``/app/static/...``         ``app.js`` and ``app.css``
``/app/sw.js``              the service worker.  Its scope is ``/app``, and a scope is a prefix of
                            the address and no folder: a page at ``/approvals`` is in it too, so
                            ``sw.js`` itself answers for the app's own addresses and no other
==========================  ======================================================================

Everything here is sent with :data:`CSP`, the worker's script as well: a worker's own requests are
judged by the policy its script came with.  The icons are the web app's
(:mod:`homelabnext.status.webapp`), at their one address.

A hub without the phone app has none of these; it answers a phone that still has the app from an
earlier day (:func:`gone`).

A request the front door refuses gets ``403`` before anything here runs; at a page's address the
refusal is a page a person can read (:func:`refused`), the same for everybody who is refused."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
from collections.abc import Iterable
from functools import cache
from pathlib import Path

from . import webapp
from .render import _CSS

STATIC = Path(__file__).with_name("static") / "app"
HOME = "/app"
PAGES = (
    HOME,
    "/app/requests",
    "/app/reading",
    "/app/group",
    "/app/lab",
    "/app/more",
    "/app/brief",
    "/app/projects",
    "/app/hubs",
)
WORKER = "/app/sw.js"
#: the parts of the app a hub may have or not: the app draws no way to one that is missing
FEATURES = ("requests", "brief", "projects")
SCRIPT_TYPE = "text/javascript; charset=utf-8"
#: address -> (file in ``static/app/``, content type)
FILES = {
    "/app/static/app.js": ("app.js", SCRIPT_TYPE),
    "/app/static/app.css": ("app.css", "text/css; charset=utf-8"),
}
HTML_TYPE = "text/html; charset=utf-8"
#: where a word of this hub goes in ``app.html``
_PLACE = re.compile(r"\{\{([a-z_]+)\}\}")
#: the icon the shell links, kept by the worker with the shell
_ICON = "/static/icon-192.png"

#: no inline script or style, no other host, no framework: everything from the hub itself
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'self'"
)
#: ``Referrer-Policy``: ``POST /approvals/decide`` wants to see where a decision comes from
HEADERS = {"Content-Security-Policy": CSP, "Referrer-Policy": "same-origin"}
#: a worker at ``/app/sw.js`` may have a scope below ``/app/`` only, and the app starts at ``/app``
WORKER_HEADERS = {**HEADERS, "Service-Worker-Allowed": HOME}

Response = tuple[int, str, bytes, dict[str, str]]


@cache
def cached(name: str) -> bytes:
    return (STATIC / name).read_bytes()


def is_page(route: str) -> bool:
    """Whether ``route`` is an address of the app that a person opens, known or not.  A name with
    a dot is a file or data, never a page; ``sw.js`` judges by the same rule."""
    return route == HOME or (
        route.startswith(HOME + "/")
        and not route.startswith(HOME + "/static/")
        and "." not in route
    )


def _pin(body: bytes) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")


def page(names: webapp.AppNames | None = None, features: Iterable[str] = FEATURES) -> bytes:
    """``app.html`` with this hub's words in it, each escaped."""
    names = names or webapp.AppNames()
    said = {**names._asdict(), "features": " ".join(features)}
    text = cached("app.html").decode("utf-8")
    # in one pass: a word that looks like another word's place stays a word
    return _PLACE.sub(lambda m: html.escape(said[m[1]]), text).encode("utf-8")


def worker(shell_page: bytes | None = None) -> bytes:
    """``sw.js`` behind two lines: the files of the shell, each with the hash the browser checks
    it against, and a version made from all of them and the worker itself.  Any change is another
    version, so another store on the phone.  ``shell_page``: as :func:`page` gives it."""
    icon = webapp.response(_ICON)
    assert icon is not None
    shell = {HOME: shell_page or page(), **{at: cached(name) for at, (name, _) in FILES.items()}}
    files = {at: _pin(body) for at, body in {**shell, _ICON: icon[2]}.items()}
    listed, code = json.dumps(files, sort_keys=True), cached("sw.js")
    version = hashlib.sha256(listed.encode("utf-8") + code).hexdigest()[:16]
    return f'const VERSION = "{version}";\nconst FILES = {listed};\n'.encode() + code


def response(
    route: str, names: webapp.AppNames | None = None, features: Iterable[str] = FEATURES
) -> Response | None:
    """The answer for an address of the app, else None.  The caller has already judged the request
    at the front door.  ``names``, ``features``: as :func:`page`."""
    if route == WORKER:
        return 200, SCRIPT_TYPE, worker(page(names, features)), WORKER_HEADERS
    if route in FILES:
        name, ctype = FILES[route]
        return 200, ctype, cached(name), HEADERS
    if is_page(route):
        return (200 if route in PAGES else 404), HTML_TYPE, page(names, features), HEADERS
    return None


def _page(title: str, heading: str, said: str, link: str) -> bytes:
    """A page of the hub's own for a person who opens the app and cannot have it.  Fixed text: it
    does not say whose hub this is."""
    return (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{title}'
        '</title><meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<style>{_CSS}</style></head><body><main><h1>{heading}</h1><p>{said}</p>"
        f'<p><a href="/">{link}</a></p></main></body></html>'
    ).encode()


_REFUSED = _page(
    "No access",
    "This account may not read the hub",
    "The lab can be reached, but the hub refused this request (HTTP 403). Whoever runs the lab "
    "can add the account to the group that may read the hub.",
    "The public status page",
)
_GONE = _page(
    "No app",
    "This hub has no phone app",
    "The website shows everything the hub knows.",
    "The website",
)


def refused(route: str) -> tuple[int, str, bytes] | None:
    """The ``403`` at an address a person opens, as a page; None for a file or data, which are
    refused like every withheld route.  Fixed text: it depends on the address alone."""
    return (403, HTML_TYPE, _REFUSED) if is_page(route) else None


def gone(route: str) -> tuple[int, str, bytes] | Response | None:
    """The answers of a hub without the phone app to a phone that still has it: a worker that
    removes itself and its stores (``sw-gone.js``), and a page that leads to the website.  A
    ``404`` for the worker would not do: a browser then keeps the old one, and the old app."""
    if route == WORKER:
        return 200, SCRIPT_TYPE, cached("sw-gone.js"), WORKER_HEADERS
    return (404, HTML_TYPE, _GONE) if is_page(route) else None
