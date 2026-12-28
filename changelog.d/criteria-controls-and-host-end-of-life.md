---
group: Added
---
- `agent-facts/every-source-measured` has a positive control. `hnx facts mcp --check` now exits 1 when
  a source answers with a fact missing or a fleet record too old, and still 100 when a source could not
  be asked (ADR-0049).
- The agent-facts, agent-ops and source-census criteria run checks of their modules (`hnx scripts run`);
  the `hnx` commands they ran before still work.
- `core-recovery/engines-supported` runs on a host: `hnx invariants units` reads the image pins and the
  pin-freshness report from the tree and they are installed beside the check. **Installer:** update the
  runtime release, then run `python tools/pin_freshness.py report --json build/pin-freshness.json`,
  render the criterion units with `--site lab/modules.yml` and install them; repeat at least every
  14 days, or the check says it could not measure.
