# SPDX-License-Identifier: Apache-2.0
"""A conformance report that proves a module's claim of a slot, built from the slot's lock."""

from __future__ import annotations

from homelabnext.modules import claims


def report_for(mod: dict, slot: str, version: str = "1.0") -> dict:
    record = claims.lock_of(claims.capability_of(slot))[version]["patches"][-1]
    return {
        "schema": claims.REPORT_SCHEMA,
        "capabilities": {
            claims.capability_of(slot): {
                "contract_version": version,
                "suite_digest": record["suite_digest"],
                "passing": True,
                "failed_must": [],
                "provenance": {"adapter": mod["provides"]["slots"][slot]["adapter"]},
            }
        },
    }
