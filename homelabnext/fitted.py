# SPDX-License-Identifier: Apache-2.0
"""A fitted threshold holds only for the model it was fitted on.

A probability threshold fitted by an eval (the context judge's abstention gate, for one) is a
property of one model at one quantisation: the same question gets another probability from another
model, and from the same weights quantised differently.  So a fitted threshold is kept with the
identity it was fitted on (``fitted_on``), the site states what is served now (``served``), and
:func:`refusal` says why the two do not allow the threshold to be used.  The served side is a
declaration from the site's model table or serving settings: a decision reply names no model, so
nothing here can read it from the wire.

This module reads no file, clock or network."""

from __future__ import annotations

from collections.abc import Mapping

__all__ = ["IDENTITY_KEYS", "refusal"]

IDENTITY_KEYS = ("model", "quantisation")


def _identity(value: Mapping[str, str] | None) -> tuple[str, ...] | None:
    got = tuple(str((value or {}).get(k) or "").strip().casefold() for k in IDENTITY_KEYS)
    return got if all(got) else None


def refusal(
    fitted_on: Mapping[str, str] | None, served: Mapping[str, str] | None, *, refit: str
) -> str | None:
    """``None`` when the threshold may be used, else one line saying why not and how to re-fit.

    ``fitted_on`` and ``served`` are ``{model, quantisation}``; letter case does not matter.
    ``refit`` says how to fit the threshold again."""
    fit, now = _identity(fitted_on), _identity(served)
    if fit is None:
        why = "it does not record the model and quantisation it was fitted on"
    elif now is None:
        why = "the served model and quantisation are not declared"
    else:
        differ = [
            f"fitted on {k} {a!r}, served is {b!r}"
            for k, a, b in zip(IDENTITY_KEYS, fit, now, strict=True)
            if a != b
        ]
        if not differ:
            return None
        why = "; ".join(differ)
    return f"fitted threshold refused: {why}. {refit}"
