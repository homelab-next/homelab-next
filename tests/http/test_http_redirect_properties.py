# SPDX-License-Identifier: Apache-2.0
"""Properties of the two redirect handlers of ``homelabnext._http`` (ADR-0048 decision 1).

A redirect :class:`SameOriginRedirectHandler` follows has, by the host and port
``http.client`` would open a connection to, the request's scheme, host and port.  The handler
decides with ``urllib.parse``; the reference asks ``http.client``, so a location the two read
differently fails.  Each request goes through urllib's own ``http_error_302``, which quotes and
joins the location before the handler sees it.  Nothing is connected.
"""

from __future__ import annotations

import email.message
import http.client
import io
import urllib.error
import urllib.parse
import urllib.request
from types import SimpleNamespace

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from homelabnext import _http
from homelabnext._http import SameOriginRedirectHandler, _NoRedirect
from tests.hypothesis_profiles import PROFILE


class _Parent:
    """Stands where the opener would: keeps the request urllib would send next."""

    sent: urllib.request.Request | None = None

    def open(self, req, timeout=None):
        self.sent = req
        return "followed"


def follow(handler_class, method: str, url: str, location: str) -> urllib.request.Request | None:
    """The request urllib would send after a 302 to ``location``, or None when it sends none."""
    handler, parent = handler_class(), _Parent()
    handler.parent = parent
    req = urllib.request.Request(url, method=method)
    req.timeout = 1
    headers = email.message.Message()
    headers["Location"] = location
    try:
        handler.http_error_302(req, io.BytesIO(), 302, "Found", headers)
    except (urllib.error.HTTPError, ValueError):  # refused, or a location urllib cannot read
        return None
    return parent.sent


class _Https(http.client.HTTPConnection):
    default_port = http.client.HTTPS_PORT  # HTTPSConnection's parsing without loading a CA store


def opened(req: urllib.request.Request) -> tuple[str, str, int] | None:
    """(scheme, host, port) of the connection urllib would open for ``req``, or None for none."""
    kind = {"http": http.client.HTTPConnection, "https": _Https}.get(req.type)
    if kind is None:
        return None
    try:
        conn = kind(req.host)
    except http.client.InvalidURL:
        return None
    return req.type, conn.host.lower(), conn.port


def netloc_text(req: urllib.request.Request) -> tuple[str, str]:
    """A wrong reference: the authority as text, so the default port spelled out differs."""
    return req.type, req.host


def check(handler_class, reference, url: str, location: str, method: str = "GET") -> None:
    sent = follow(handler_class, method, url, location)
    if sent is None:
        return
    assert method in ("GET", "HEAD"), f"followed a {method}"
    if reference(sent) is None:  # urllib would open no connection
        return
    assert reference(sent) == reference(urllib.request.Request(url)), (url, location, sent.full_url)


A, B = "a.example.com", "b.example.com"
V6, V6_OTHER = "[2001:db8::1]", "[2001:db8::2]"
ALT, HTTP, HTTPS = 8080, 80, 443  # ports
URLS = (
    f"http://{A}/x",
    f"https://{A}/x",
    f"http://{A}:{ALT}/x",
    f"https://{V6}:{ALT}/x",
)
PLAIN, TLS, SIX = URLS[0], URLS[1], URLS[3]
SEEDS = [
    (PLAIN, "/y"),
    (PLAIN, "y?z=1"),
    (PLAIN, f"http://{A.upper()}:{HTTP}/y"),
    (TLS, f"//{A}:{HTTPS}/y"),
    (TLS, f"http://{A}/y"),
    (PLAIN, f"http://{B}/y"),
    (PLAIN, f"http://{A}:{ALT}/y"),
    (PLAIN, f"http://{A}@{B}/y"),
    (PLAIN, f"http://{B}\\@{A}/y"),
    (PLAIN, f"http://{A}%2e{B}/y"),
    (PLAIN, f"http://{A} :{HTTP}/y"),
    (PLAIN, f"http://{A}:\uff18\uff10/y"),
    (SIX, f"https://{V6}:{ALT}/y"),
    (SIX, f"https://{V6_OTHER}:{ALT}/y"),
]

_HOSTS = [A, A.title(), B, f"{A}.", V6, "localhost", ""]
_PORTS = ["", ":", ":80", ":443", ":8080", ":8443", ":0", ":080", ":+80", ":65616"]
_ODD = st.sampled_from(["", "@", "\\", "%", "%40", "%2f", "#", "?", " ", "\t", "\r\n", "[", "]"])
_BUILT = st.builds(
    "".join,
    st.tuples(
        st.sampled_from(["http:", "https:", "HTTP:", "ftp:", "file:", ""]),
        st.sampled_from(["//", "///", "/", "", "\\\\"]),
        _ODD,
        st.sampled_from(_HOSTS),
        _ODD,
        st.sampled_from(_PORTS),
        _ODD,
        st.sampled_from(["", "/y", "?q", "#f"]),
    ),
)
#: a whole URL one step from a request's own: the scheme, host, port or userinfo differs
_NEAR = st.builds(
    "{}://{}{}{}/y".format,
    st.sampled_from(["http", "https"]),
    st.sampled_from(["", "u@", f"{B}@", f"{B}\\@", "@"]),
    st.sampled_from([A, B, V6, V6_OTHER]),
    st.sampled_from(["", f":{HTTP}", f":{HTTPS}", f":{ALT}"]),
)
#: nothing odd about it: often a request's own host and port under the other scheme
_SAME_PLACE = st.builds(
    "{}://{}:{}/y".format,
    st.sampled_from(["http", "https"]),
    st.sampled_from([A, V6]),
    st.sampled_from([HTTP, HTTPS, ALT]),
)
#: a header is latin-1 on the wire
LOCATIONS = _SAME_PLACE | _NEAR | _BUILT | st.text(st.characters(max_codepoint=255), max_size=40)


@pytest.mark.parametrize("url,location", SEEDS)
def test_the_seeds_hold(url, location):
    check(SameOriginRedirectHandler, opened, url, location)


@PROFILE
@given(url=st.sampled_from(URLS), location=LOCATIONS, method=st.sampled_from(["GET", "HEAD"]))
@example(url=PLAIN, location=f"http://{A}:{HTTP}/y", method="GET")
@example(url=TLS, location=f"http://{A}:{HTTPS}/y", method="GET")  # the scheme alone differs
@example(url=PLAIN, location=f"https://{A}:{HTTP}/y", method="GET")
@example(url=PLAIN, location=f"http://{B}/y", method="GET")  # the host alone differs
@example(url=SIX, location=f"https://{V6_OTHER}:{ALT}/y", method="GET")
@example(url=PLAIN, location=f"http://{B}@{A}/y", method="GET")  # the authority is ambiguous
@example(url=PLAIN, location=f"http://{B}\\@{A}/y", method="GET")
def test_a_followed_redirect_keeps_the_origin(url, location, method):
    check(SameOriginRedirectHandler, opened, url, location, method)


@PROFILE
@given(location=LOCATIONS, method=st.sampled_from(["POST", "PUT", "PATCH", "DELETE"]))
def test_only_a_get_or_head_is_followed(location, method):
    assert follow(SameOriginRedirectHandler, method, URLS[0], location) is None


def check_all(handler_class, reference) -> None:
    for url, location in SEEDS:
        check(handler_class, reference, url, location)


def test_the_property_can_fail():
    """Against the wrong reference one seed breaks it, and a handler that follows everything
    (urllib's own) breaks it against the right one."""
    with pytest.raises(AssertionError):
        check_all(SameOriginRedirectHandler, netloc_text)
    with pytest.raises(AssertionError):
        check_all(urllib.request.HTTPRedirectHandler, opened)


def _without_the_authority_check(url: str):
    """``urlsplit``, showing the handler an authority with nothing ambiguous in it."""
    p = urllib.parse.urlsplit(url)
    return SimpleNamespace(scheme=p.scheme, hostname=p.hostname, port=p.port, netloc="")


_ORIGIN = _http._origin
#: each of the handler's three checks taken out, as (name in ``_http``, what stands there)
WEAKENED = {
    "scheme": ("_origin", lambda url: _ORIGIN(url)[1:]),
    "host": ("_origin", lambda url: (_ORIGIN(url)[0], _ORIGIN(url)[2])),
    "authority": (
        "urllib",
        SimpleNamespace(
            error=urllib.error,
            parse=SimpleNamespace(
                urljoin=urllib.parse.urljoin, urlsplit=_without_the_authority_check
            ),
        ),
    ),
}


@pytest.mark.parametrize("check_removed", WEAKENED)
def test_the_property_fails_without_each_check(monkeypatch, check_removed):
    name, stand_in = WEAKENED[check_removed]
    monkeypatch.setattr(_http, name, stand_in)
    with pytest.raises(AssertionError):
        test_a_followed_redirect_keeps_the_origin()


def never_followed(handler_class, location: str, method: str) -> None:
    assert follow(handler_class, method, URLS[0], location) is None, (handler_class, location)


@PROFILE
@given(location=LOCATIONS, method=st.sampled_from(["GET", "HEAD", "POST", "PUT", "DELETE"]))
@example(location="/y", method="GET")
def test_no_redirect_never_follows(location, method):
    never_followed(_NoRedirect, location, method)


def test_never_following_can_fail():
    with pytest.raises(AssertionError):
        never_followed(urllib.request.HTTPRedirectHandler, "/y", "GET")
