# SPDX-License-Identifier: Apache-2.0
"""A catalog token obtained with the OAuth2 client credentials grant (RFC 6749 section 4.4).

:class:`ClientCredentials` is the ``auth`` of a :class:`~.rest_catalog.RestCatalog`: calling it
gives the ``Authorization`` value, fetching a token when there is none or the held one is about to
end, and :meth:`~ClientCredentials.renew` drops the held token (the catalog answered 401).  The
token is held in memory only, neither it nor the client secret is ever in a message, and a failure
is a :class:`~.errors.LakeError`: no token, no call.  The token endpoint is https, or plain http to
loopback only; ``ca_file`` is trusted for it beside the system's roots, no redirect is followed and
no proxy is used.
"""

from __future__ import annotations

import http.client
import json
import math
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

from homelabnext._http import check_plaintext, credential_opener, read_bounded

from .errors import LakeError

__all__ = ["ClientCredentials"]

#: renewed this many seconds before it ends (or at half its life, when that is later)
EARLY_S = 30.0
_TOKEN = re.compile(r"[\x21-\x7e]{1,16384}")
_ERROR_CODE = re.compile(r"[a-z_]{1,64}")


class ClientCredentials:
    def __init__(
        self,
        token_url: str,
        client_id: str,
        secret: Callable[[], str],
        *,
        scope: str = "",
        audience: str = "",
        ca_file: str | None = None,
        timeout: float = 15.0,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        parts = urllib.parse.urlsplit(token_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise LakeError("the token endpoint must be an http(s) URL")
        try:
            check_plaintext(token_url, credentials=True, allow_plaintext=False)
        except ValueError as exc:
            raise LakeError(f"token endpoint: {exc}") from None
        self._url = token_url
        self._client_id = client_id
        self._secret = secret
        self._extra = {k: v for k, v in (("scope", scope), ("audience", audience)) if v}
        # a site's sign-in often has a public certificate while the catalog has the private CA's
        self._opener = credential_opener(ca_file, system_roots=True)
        self._timeout = timeout
        self._monotonic = monotonic
        self._token: str | None = None
        self._renew_at = math.inf

    def __repr__(self) -> str:
        return "ClientCredentials(<token endpoint>)"

    def __call__(self) -> str:
        if self._token is None or self._monotonic() >= self._renew_at:
            self._fetch()
        return f"Bearer {self._token}"

    def renew(self) -> None:
        """Drop the held token: the next call fetches another."""
        self._token = None

    def _fetch(self) -> None:
        self._token = None
        asked = self._monotonic()
        form = {
            "grant_type": "client_credentials",
            "client_id": self._client_id,
            "client_secret": self._secret(),
            **self._extra,
        }
        req = urllib.request.Request(
            self._url,
            data=urllib.parse.urlencode(form).encode("ascii"),
            headers={"Accept": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                doc = json.loads(read_bounded(resp, 1 << 16))
        except urllib.error.HTTPError as exc:
            # the status and the RFC 6749 error code only: a reply can echo the request
            raise LakeError(
                f"catalog sign-in: the token endpoint answered HTTP {exc.code}{_why(exc)}"
            ) from None
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise LakeError(
                f"catalog sign-in: no token from the token endpoint ({type(exc).__name__})"
            ) from None
        token = doc.get("access_token") if isinstance(doc, dict) else None
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            raise LakeError("catalog sign-in: the token endpoint returned no usable access token")
        life = doc.get("expires_in")
        if isinstance(life, int | float) and math.isfinite(life) and life > 0:
            self._renew_at = asked + max(life - EARLY_S, life / 2)
        else:  # no stated life: kept until the catalog refuses it
            self._renew_at = math.inf
        self._token = token


def _why(exc: urllib.error.HTTPError) -> str:
    try:
        code = json.loads(exc.read(4000)).get("error")
    except (OSError, http.client.HTTPException, ValueError, AttributeError):
        return ""
    return f" ({code})" if isinstance(code, str) and _ERROR_CODE.fullmatch(code) else ""
