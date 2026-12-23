# SPDX-License-Identifier: Apache-2.0
"""Retro: search the lake's old events for indicators that arrived later (PRJ-076, slice R1).

This slice is the core and a person's own sweep: normalise a list of indicators, skip what must
not be searched (with the reason), plan whole-day spans, build read-only statements, and report
what the lake held.  It stores nothing and tells no one.  A hit is a thing to look at, never a
finding: every sighting is labelled ``found_how = "retro"`` and ``caught_at_the_time = False``.

Slice R2 adds the job (``hnx retro run``): intake since a per-type mark (a time), batch sweeps joined
against the lake's history inside fixed bounds, and a negative control before every run.  It writes
only its own ``retro`` namespace (``tables.py``) and sends nothing (``docs/retro.md``).
"""
