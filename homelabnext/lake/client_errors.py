# SPDX-License-Identifier: Apache-2.0
"""What can go wrong between a client and the query engine.

These are not in :mod:`homelabnext.lake.errors`: that module is part of the lake contract, whose surface is frozen per
version (``conformance/versions/``), and no other lake implementation has to raise them.
"""

from __future__ import annotations

from .errors import LakeError


class QueryTimeout(LakeError):
    """The client's own deadline passed and the statement was cancelled."""


class EngineUnreachable(LakeError):
    """No answer from the query engine: the request did not get through."""
