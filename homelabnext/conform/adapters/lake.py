# SPDX-License-Identifier: Apache-2.0
"""Target-file factories for the lake capabilities on real products.

``make_lake`` builds a :class:`homelabnext.lake.trino_rest.TrinoRestLake`: queries through the
``lake-query`` endpoint (Trino), metadata and the batch ledger through the ``lake-catalog``
endpoint (an Iceberg REST catalog such as Lakekeeper).  Both suites, ``lake-query`` and
``lake-catalog``, need the whole ``LakeClient`` (they seed through ``write_batch`` and count
through ``query``), so both targets use this one factory.

Every subject of one run shares a scratch namespace ``hnx_conform_<run>`` (created with the pinned
tables on first use), so a run never sees another run's rows.  Plain ``http`` is accepted only to
a loopback address unless ``allow_plaintext=True`` (the same rule as ``TrinoLake``).

**Every reader signs in to the engine** (ADR-0033 decision 6: the row filters of
``lake-access.json`` are keyed on the session user, so a user named by a bare header would make
every ceiling honour-system).  ``credential`` is a secret reference (``secret:<name>``, never a
value), delivered in ``HNX_SECRET_<NAME>`` (:func:`homelabnext.registry.model.secret_env_name`)
or handed over as ``password_reader`` by a caller that reads it from a file:
the reader's password in the engine's per-reader password file.  The engine client sends it as
HTTP Basic for the reader's login (:func:`homelabnext.lake.trino_http.engine_login`;
:func:`reader_secret` is the conventional name).  ``catalog_credential`` is a second secret
reference, the catalog's bearer token, when the catalog asks for one.  For a catalog that takes
tokens of an OpenID provider, ``catalog_token_url``, ``catalog_client_id`` and
``catalog_client_secret`` (a reference) make the catalog client fetch and renew its own
(:class:`homelabnext.lake.client_credentials.ClientCredentials`).  With a credential, both
clients send through :func:`homelabnext._http.credential_opener` (``ca_file`` for a private CA):
no redirect is followed and no proxy is used, so the credential reaches only the endpoint.  A
credential goes over https only, ``allow_plaintext`` or not, except to loopback; a catalog token
a header cannot carry (a stray newline) is refused naming its secret, never quoting it.

**A ``lake-query`` endpoint that is not loopback is refused without a credential**, outright:
there is no flag that reads a lab's lake unauthenticated.  Only the lab-in-a-box, bound to
loopback, runs without one.  The value is read from its variable when the lake is built (a
missing one fails at once) and again at every request, so no object holds it.
"""

from __future__ import annotations

import os
import re
import urllib.parse
from collections.abc import Callable, Mapping
from typing import Any

from homelabnext._http import check_plaintext, credential_opener, is_loopback
from homelabnext.lake.client_credentials import ClientCredentials
from homelabnext.lake.errors import LakeError
from homelabnext.lake.rest_catalog import RestCatalog
from homelabnext.lake.trino_http import TrinoHTTP, engine_login, password_auth
from homelabnext.lake.trino_rest import InsertOnlyLake, TrinoRestLake
from homelabnext.registry.model import secret_env_name

from ._env import AdapterConfigError, env_secret, resolve, run_token

__all__ = [
    "READERS",
    "engine_login",
    "make_clients",
    "make_insert_lake",
    "make_lake",
    "password_auth",
    "reader_secret",
]

#: the secret-store area holding each reader's engine password (:func:`reader_secret`)
READERS = "lake-query/readers"
# Not homelabnext.mcp.credentials.SECRET_REF: a reader's secret is named after its login, and a
# login may hold '.' and start with a digit (lake_access.READER_RE), which that shape refuses.
_SECRET_REF = re.compile(r"secret:[a-z0-9][a-z0-9/_.-]{0,127}")


def reader_secret(user: str) -> str:
    """The conventional secret reference of ``user``'s engine password: the secret
    ``lake-query/readers/<login>`` (for ``analyzer:novelty`` the secret
    ``lake-query/readers/analyzer.novelty``, delivered in
    ``HNX_SECRET_LAKE_QUERY_READERS_ANALYZER_NOVELTY``)."""
    return f"secret:{READERS}/{engine_login(user)}"


def _secret_ref(ref: Any, what: str) -> str:
    if not (isinstance(ref, str) and _SECRET_REF.fullmatch(ref)):
        raise AdapterConfigError(f"{what} is a secret name (secret:<name>), never a value")
    return ref


def _secret(ref: Any, what: str) -> Callable[[], str]:
    # checked now, read again at every request
    return env_secret(secret_env_name(_secret_ref(ref, what)))


def _header_safe(value: str, ref: str) -> str:
    """``value`` when a header can carry it; otherwise an error naming the secret, never the
    value (urllib's own "Invalid header value" error quotes the whole header, token included)."""
    if any(ord(c) < 0x21 or ord(c) == 0x7F for c in value):
        raise LakeError(
            f"the secret {ref} ({secret_env_name(ref)}) holds a character a header "
            "cannot carry (whitespace or a control character)"
        )
    return value


def _url(
    capability: str,
    resolver: Any,
    domain: str | None,
    allow_plaintext: bool,
    *,
    credentials: bool = True,
) -> str:
    ep = resolve(capability, resolver=resolver, domain=domain, schemes=("http", "https"))
    try:
        check_plaintext(ep.url, credentials=credentials, allow_plaintext=allow_plaintext)
    except ValueError as exc:
        raise LakeError(f"{capability} endpoint: {exc}") from None
    return ep.url


#: what ``engine_options`` may set on the engine client (make_clients)
ENGINE_OPTIONS = frozenset(
    {"catalog", "schema", "source", "timeout", "max_bytes", "session", "monotonic"}
)


def make_clients(
    *,
    domain: str | None = None,
    resolver: Any = None,
    warehouse: str | None = None,
    warehouse_env: str = "LAB_WAREHOUSE",
    user: str = "hnx-conform",
    api_root: str = "/catalog",
    catalog_prefix_optional: bool = False,
    allow_plaintext: bool = False,
    credential: str | None = None,
    password_reader: Callable[[], str] | None = None,
    catalog_credential: str | None = None,
    catalog_token_url: str | None = None,
    catalog_client_id: str | None = None,
    catalog_client_secret: str | None = None,
    catalog_client_scope: str = "",
    catalog_client_audience: str = "",
    ca_file: str | None = None,
    engine_options: Mapping[str, Any] | None = None,
    catalog_max_bytes: int | None = None,
    with_catalog: bool = True,
) -> tuple[Any, RestCatalog | None]:
    """The engine client and the catalog client :func:`make_lake` reads and writes through, as
    ``user`` (see the module doc for ``credential`` and ``catalog_credential``); nothing is sent
    while they are built.  ``engine_options`` are the engine client's own settings among
    :data:`ENGINE_OPTIONS` (a session catalog and schema, session properties, the per-request
    timeout, the reply size bound); ``catalog_max_bytes`` bounds a catalog reply (default 16 MiB; a
    table with many snapshots has large metadata); never its endpoint, user, sign-in or opener, which are this
    function's to set.

    ``password_reader`` is for a caller that has read the password itself (from a credential
    file): it is called at every request for the password of the ``credential`` secret, in place
    of that secret's variable, so the value never enters the process environment, which every
    child process inherits."""
    if password_reader is not None and (credential is None or not callable(password_reader)):
        raise AdapterConfigError("password_reader is a function, given with its credential's name")
    extra = dict(engine_options or {})
    unknown = sorted(set(extra) - ENGINE_OPTIONS)
    if unknown:
        raise AdapterConfigError(f"engine_options: not an engine setting {unknown}")
    signs = (catalog_token_url, catalog_client_id, catalog_client_secret)
    if any(signs) and (not all(signs) or catalog_credential is not None):
        raise AdapterConfigError(
            "a catalog client is catalog_token_url, catalog_client_id and catalog_client_secret "
            "together, in place of catalog_credential"
        )
    catalog_signs_in = catalog_credential is not None or any(signs)
    wh = warehouse or os.environ.get(warehouse_env, "")
    if not wh and with_catalog:
        raise LookupError(f"no warehouse: pass warehouse= or set {warehouse_env}")
    query_url = _url("lake-query", resolver, domain, allow_plaintext)
    # the catalog is sent only its own bearer token (never the engine's password): a catalog without
    # sign-in (a network-only catalog, the site's choice) may be plain http when no token goes to it
    if not with_catalog and catalog_signs_in:
        raise AdapterConfigError("a catalog sign-in without a catalog")
    catalog_url = None
    if with_catalog:
        catalog_url = _url(
            "lake-catalog",
            resolver,
            domain,
            allow_plaintext,
            credentials=catalog_signs_in,
        )
    if credential is None and not is_loopback(urllib.parse.urlsplit(query_url).hostname):
        raise LakeError(
            f"lake-query endpoint is not loopback, so {user!r} must sign in to the engine: pass "
            f"credential= (a secret reference, conventionally {reader_secret(user)})"
        )
    signed_in = credential is not None or catalog_signs_in
    sends = (
        ("lake-query", query_url, credential is not None),
        ("lake-catalog", catalog_url, catalog_signs_in),
    )
    for capability, url, sent in sends:
        if url is None:
            continue
        parts = urllib.parse.urlsplit(url)
        if sent and parts.scheme != "https" and not is_loopback(parts.hostname):
            # allow_plaintext cannot send a password in clear to another host (the engine's
            # password authenticator takes it over https only anyway)
            raise LakeError(f"{capability} endpoint: a credential goes over https only")
    opener = credential_opener(ca_file) if signed_in else None
    auth = None
    if credential is not None:
        if password_reader is None:
            password = _secret(credential, "credential")
        else:
            _secret_ref(credential, "credential")
            password = password_reader
        auth = password_auth(user, password)
    bearer = None
    if catalog_credential is not None:
        token, ref = _secret(catalog_credential, "catalog_credential"), catalog_credential
        bearer = lambda: f"Bearer {_header_safe(token(), ref)}"  # noqa: E731
    elif catalog_token_url:
        bearer = ClientCredentials(
            catalog_token_url,
            catalog_client_id,
            _secret(catalog_client_secret, "catalog_client_secret"),
            scope=catalog_client_scope,
            audience=catalog_client_audience,
            ca_file=ca_file,
        )
    engine = TrinoHTTP(query_url, user=user, auth=auth, opener=opener, **extra)
    if catalog_url is None:
        return engine, None
    catalog = RestCatalog(
        catalog_url,
        warehouse=wh,
        api_root=api_root,
        prefix_optional=catalog_prefix_optional,
        auth=bearer,
        opener=opener,
        **({} if catalog_max_bytes is None else {"max_bytes": catalog_max_bytes}),
    )
    return engine, catalog


def make_lake(
    *,
    namespace: str = "auto",
    engine_catalog: str | None = None,
    trino_catalog: str = "iceberg",
    schemas: Any = None,
    ensure: bool = True,
    evolve_additive: bool = False,
    max_query_length: int | None = None,
    dedupe_lookup_off: Any = (),
    host: str | None = None,
    **clients: Any,
) -> TrinoRestLake:
    """The lake of the registry's ``lake-query`` and ``lake-catalog`` endpoints: ``clients`` are
    :func:`make_clients`' keywords (``domain``, ``warehouse``, ``user``, ``credential``, ...).

    ``engine_catalog`` is the query engine's name for the lake catalog the site configured
    (the keyword under it is the name target files use, read when this one is not given).
    ``schemas`` are the tables the lake knows (default: the core's pinned OCSF subsets) and
    ``ensure`` says whether building it creates the namespace and any missing table (default: it
    does; ``False`` creates and alters nothing, so a reader or a checker never makes a table).
    ``evolve_additive`` (with ``ensure``) adds the pinned optional columns an existing table lacks,
    and nothing else (a writer of its own fresh tables, never an imported one).
    ``max_query_length`` (default: the adapter's, below the engine's default ``query.max-length``),
    ``dedupe_lookup_off`` (tables written without the key lookup) and ``host`` (recorded in each batch
    ledger entry, to observe a second writer) are the write path's knobs (``TrinoRestLake``)."""
    engine, catalog = make_clients(**clients)
    ns = f"hnx_conform_{run_token()}" if namespace == "auto" else namespace
    return TrinoRestLake(
        engine,
        catalog,
        namespace=ns,
        trino_catalog=engine_catalog or trino_catalog,
        schemas=schemas,
        ensure=ensure,
        evolve_additive=evolve_additive,
        dedupe_lookup_off=dedupe_lookup_off,
        host=host,
        **({} if max_query_length is None else {"max_query_length": max_query_length}),
    )


def make_insert_lake(
    *,
    namespace: str,
    engine_catalog: str | None = None,
    schemas: Any = None,
    max_query_length: int | None = None,
    **clients: Any,
) -> InsertOnlyLake:
    """A writer that reaches the query engine only (:class:`.trino_rest.InsertOnlyLake`): no
    catalog, no warehouse.  ``clients`` are :func:`make_clients`' keywords for the engine."""
    engine, _ = make_clients(with_catalog=False, **clients)
    return InsertOnlyLake(
        engine,
        namespace=namespace,
        engine_catalog=engine_catalog,
        schemas=schemas,
        **({} if max_query_length is None else {"max_query_length": max_query_length}),
    )
