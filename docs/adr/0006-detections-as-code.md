---
summary: Detections are authored once in Sigma and cited by logical id, not copied per product.
summary_of: outline:sha256:0b473ec2dc9e7a63
build: built
---
# ADR-0006: Detections are authored in Sigma, compiled to the engine, and referenced by logical id

- **Status:** accepted (by the operator, 2026-12-22)
- **Date:** 2026-10-15
- **Related:** ADR-0001, ADR-0005, `detections/`
- **Amended:** 2026-11-07 by ADR-0049 (decision 2): decision 4's native rule is allowed only when
  Sigma cannot carry it, and a module's native detection names its engine and a `native_reason`
  from a closed list (`engine-correlation`, `decoder`, `list-lookup`, `stock-override`)
- **Amended-by:** ADR-0049

## Context

Detections written directly in one engine's native rule format inherit that engine's authoring
traps, and engine-specific rule numbers end up cited in agent instructions, dossiers and
decision specs. Changing the rule engine would then mean rewriting prose as well as rules.

## Decision

1. New detections are authored in Sigma with `must_fire`, `must_not_fire` and `evasion`
   fixtures, and compiled to an engine through a backend (a generic backend ships; the engine
   adapters are interfaces with a fake).
2. Every detection has a logical id (`det:<slug>`). Instructions, dossiers, ledgers and decision
   specs cite logical ids; a generated map resolves them to engine rule numbers. A raw rule
   number in prose or a spec is a lint failure.
3. Alert severity at the automation seam is the OCSF `severity_id`, not an engine-specific level.
   (Built: `homelabnext/detections/severity.py` holds the one table, from Sigma's `level`, the
   alert event's `severity` and the engine rule level (0 to 15) to `severity_id` 0 to 6 and 99;
   `Rule.severity_id` carries it, and the `alert.created` event (schema 1.3) carries an optional
   `data.severity_id`, set by the SIEM integration and read by the alert intake, which returns it
   with each alert and in the page.)
4. A rule without fixtures fails the gate. Rules that cannot be expressed in Sigma stay native
   with a stated reason. (Built: native rules and their lint live in `homelabnext/detections/native.py`.
   `compile` still names each rule a backend cannot express, leaves it out of the bundle and
   exits non-zero, never aborting the bundle.)

## Consequences

- Swapping the engine is a backend change plus a re-run of the fixture gate.
- Some engine-only constructs will not express in Sigma.

## Alternatives

Keep the engine's native format as the authoring format: cheapest today, and it maximises the
cost of the one swap that is hardest to make later.
