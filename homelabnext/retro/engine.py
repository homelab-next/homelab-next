# SPDX-License-Identifier: Apache-2.0
"""The job's sign-in to the query engine, with a deadline on every statement and a row bound.

Built on the shared client factory as the defence graph's builder is.  The deadline is always
sent; there is no way to call :meth:`Engine.query` without one.  A statement past its deadline is
cancelled by the client and raises :class:`~homelabnext.lake.errors.LakeError`.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any

from homelabnext._secretfile import SecretFileError, read_secret_file
from homelabnext.lake.errors import LakeError
from homelabnext.lake.sqlparams import check_params, to_qmark

from .model import RetroError
from .settings import CREDENTIAL_REF, DEFAULT_USER

__all__ = ["ENGINE_MAX_ROWS", "Engine", "open_engine"]

#: the most rows one reply may carry; every statement also limits itself, this is the backstop
ENGINE_MAX_ROWS = 200 * 500 + 2


class Engine:
    """``query(sql, params)`` on a client, always with the deadline."""

    sql_dialect = "struct"

    def __init__(self, client: Any, *, deadline_s: float):
        if not deadline_s > 0:
            raise RetroError("the statement deadline is a positive number of seconds")
        self._client, self._deadline = client, float(deadline_s)

    def query(self, sql: str, params: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        text, args = to_qmark(sql, check_params(sql, params))
        return self._client.execute(
            text, args, max_rows=ENGINE_MAX_ROWS, deadline=self._deadline
        ).rows


def open_engine(live: Mapping[str, Any], *, deadline_s: float) -> Engine:
    """The engine client for the job: ``live`` is the settings' ``lake`` section; its
    ``credential_file`` is read here (owner-only, 0600) and the password is kept in the process
    environment under :data:`CREDENTIAL_REF`, never in an argument."""
    from homelabnext.conform.adapters._env import AdapterConfigError
    from homelabnext.conform.adapters.lake import make_clients
    from homelabnext.registry.model import secret_env_name

    try:
        password = read_secret_file(live["credential_file"], "lake.credential_file")
    except SecretFileError as exc:
        raise RetroError(str(exc)) from None
    os.environ[secret_env_name(CREDENTIAL_REF)] = password
    try:
        client, _catalog = make_clients(
            domain=live["domain"],
            warehouse=live["warehouse"],
            user=live.get("user", DEFAULT_USER),
            credential=CREDENTIAL_REF,
            ca_file=live.get("ca_file"),
        )
    except (AdapterConfigError, LakeError, LookupError, ValueError) as exc:
        raise LakeError(f"lake endpoints: {exc}") from None
    return Engine(client, deadline_s=deadline_s)
