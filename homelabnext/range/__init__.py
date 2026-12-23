# SPDX-License-Identifier: Apache-2.0
"""Range composer (modules/range-composer): check a named range's manifest and print its plan.

Plan only: nothing in this package starts a process, opens a socket or writes a file. Importing it
binds the name ``range`` in ``homelabnext/__init__.py``, which therefore must not use the builtin."""

from .plan import ROLE_TEMPLATES, Claim, Plan, Row

__all__ = ["ROLE_TEMPLATES", "Claim", "Plan", "Row"]
