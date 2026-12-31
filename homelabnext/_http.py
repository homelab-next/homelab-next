# SPDX-License-Identifier: Apache-2.0
"""Shared guards for the stdlib HTTP clients (notify, events forwarder, OpenAI-compatible adapter).

* :func:`check_plaintext` refuses to send credentials over plain ``http`` to a host that is not
  loopback unless the caller passed ``allow_plaintext=True`` (the same rule as
  :class:`homelabnext.lake.trino.TrinoLake`).
* :func:`safe_opener` follows a redirect only to the same scheme, host and port, so an
  ``Authorization`` header is never replayed to another origin and https is never downgraded,
  and only for a GET or HEAD: any other method's 3xx is the ``HTTPError`` (urllib would turn a
  POST answered 301/302/303 into a GET with no body).  A ``303`` after a write the server
  processed is therefore reported as an error; no caller retries a 3xx, so a manual re-run of
  a create that is not idempotent may duplicate it.
* No opener here uses a proxy from the environment: ``HTTP(S)_PROXY``
  would receive each request's ``Authorization`` (or ``X-Vault-Token``) header, in clear
  for http.  Lab endpoints are reached directly.  A deployment that needs an egress proxy says
  so explicitly: it passes the client an ``opener=`` built with its own
  ``urllib.request.ProxyHandler`` (the events forwarder, the notify sender, the lake clients),
  or a ``transport=`` for the model client; a model call to a cloud provider goes through the
  LLM gateway, whose ``-upstream-proxy`` is that path's proxy.  The events forwarder, the
  notify sender or a direct-mode model client pointed at a public host behind an egress proxy
  need that.
* :func:`no_redirect_urlopen` follows no redirect (a 3xx surfaces as an ``HTTPError``) and uses
  no proxy, for a POST whose 2xx answer is read as an acknowledgement and which may carry a
  credential (the events forwarder, notify).  A ``303`` after a write the server processed is
  reported as an error here too; the events forwarder's retry of it is safe because every
  send carries an idempotency key.
* :func:`credential_opener` follows no redirect and uses no proxy, for a request carrying a key
  (the st2 bridge's webhook, the gateway's usage reader).
* :func:`read_bounded` reads at most ``limit`` bytes and refuses a longer reply instead of
  buffering whatever a server chooses to send.
* :func:`send_json` writes a JSON reply from a stdlib ``BaseHTTPRequestHandler`` (the fake and
  callback servers adapters run in-process).
* :func:`content_length` reads a request's ``Content-Length`` as ASCII digits only.
"""

from __future__ import annotations

import ipaddress
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_MAX_BYTES = 1 << 20  # 1 MiB
_LENGTH_RE = re.compile(r"[0-9]{1,18}")


def content_length(value: str | None) -> int | None:
    """A ``Content-Length`` header's value (surrounding whitespace ignored) when it is ASCII
    digits only, else None.  ``str.isdigit`` is true for ``"\u00b2"``, on which ``int`` then
    raises, and ``int`` itself reads full-width or Arabic-Indic digits, ``_`` and a sign: a
    handler that trusted either answered nothing and logged nothing."""
    if value is None:
        return None
    text = value.strip()
    return int(text) if _LENGTH_RE.fullmatch(text) else None


class ResponseTooLarge(ValueError):
    """The server sent more than the caller's limit."""


def is_loopback(host: str | None) -> bool:
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


#: plaintext schemes and their TLS counterparts (``nats://`` is NATS without TLS, ``tls://`` with;
#: the NATS adapter makes ``tls://`` handshake first, so it never waits for the server to ask)
PLAINTEXT_SCHEMES = {"http": "https", "nats": "tls"}


def check_plaintext(url: str, *, credentials: bool, allow_plaintext: bool) -> None:
    """ValueError when ``url`` is plaintext (``http://``, ``nats://``) to a non-loopback host and
    credentials would go."""
    parts = urllib.parse.urlsplit(url)
    secure = PLAINTEXT_SCHEMES.get(parts.scheme)
    if credentials and secure and not allow_plaintext and not is_loopback(parts.hostname):
        raise ValueError(
            f"refusing to send credentials over plaintext {parts.scheme} to {parts.hostname}: "
            f"use {secure} or pass allow_plaintext=True explicitly"
        )


def _origin(url: str) -> tuple[str, str, int | None]:
    p = urllib.parse.urlsplit(url)
    default = {"http": 80, "https": 443}.get(p.scheme)
    return p.scheme, (p.hostname or "").lower(), p.port or default


class SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only for a GET or HEAD, and only within the same scheme, host and port;
    refuse anything else.  urllib resends a POST answered 301/302/303 as a GET with no body, and
    a 2xx to that GET would read as the write's result, so any other method's 3xx surfaces as
    the ``HTTPError`` instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        if req.get_method() not in ("GET", "HEAD"):
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                f"refusing to follow a redirect of a {req.get_method()} ({msg})",
                headers,
                fp,
            )
        # userinfo, a backslash or a percent-escape in the authority is read differently by
        # urlsplit and by http.client (which host is the origin?), and a bad port or bracket
        # makes urlsplit raise: neither is followed, both are the HTTPError
        why = None
        try:
            target = urllib.parse.urljoin(req.full_url, newurl)
            if any(c in urllib.parse.urlsplit(target).netloc for c in "@\\%"):
                why = "refusing redirect to an ambiguous authority"
            elif _origin(target) != _origin(req.full_url):
                why = "refusing cross-origin redirect"
        except ValueError:
            why = "refusing redirect to an invalid URL"
        if why:
            raise urllib.error.HTTPError(req.full_url, code, f"{why} ({msg})", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: the 3xx surfaces as an HTTPError."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def credential_opener(
    ca_file: str | None = None, *, system_roots: bool = False
) -> urllib.request.OpenerDirector:
    """An opener for a request that carries a credential to one origin: https verified
    (``ca_file`` for a private CA, trusted alone, or beside the system's roots with
    ``system_roots``), no redirect followed (a 3xx is the answer), and no proxy (the
    environment's ``HTTP(S)_PROXY`` would get the credential, in clear for http)."""
    ctx = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
    if ca_file and system_roots:
        ctx.load_default_certs()
    return urllib.request.build_opener(
        _NoRedirect, urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)
    )


def safe_opener() -> urllib.request.OpenerDirector:
    """An opener with :class:`SameOriginRedirectHandler` and no proxy (see the module
    docstring: every caller reaches a lab endpoint, most with a credential)."""
    return urllib.request.build_opener(SameOriginRedirectHandler, urllib.request.ProxyHandler({}))


def safe_urlopen(req: Any, timeout: float | None = None) -> Any:
    """Drop-in for ``urllib.request.urlopen`` with :class:`SameOriginRedirectHandler` and no
    proxy."""
    return safe_opener().open(req, timeout=timeout)


def no_redirect_urlopen(req: Any, timeout: float | None = None) -> Any:
    """Drop-in for ``urllib.request.urlopen`` that follows no redirect (a POST redirected by
    urllib arrives as a GET with no body, and a 2xx to that GET would read as delivered) and
    uses no proxy (the environment's ``HTTP(S)_PROXY`` would get the request's
    ``Authorization`` header, in clear for http)."""
    return urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({})).open(
        req, timeout=timeout
    )


def read_bounded(resp: Any, limit: int = DEFAULT_MAX_BYTES) -> bytes:
    data = resp.read(limit + 1)
    if len(data) > limit:
        raise ResponseTooLarge(f"response larger than {limit} bytes")
    return data


def send_json(handler: Any, status: int, doc: Any) -> None:
    """Send ``doc`` as a complete JSON response with its length set."""
    data = json.dumps(doc).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(data)))
    handler.end_headers()
    handler.wfile.write(data)
