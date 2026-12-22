---
group: Added
---
- **A nightly database copy for the modules that are no compose application** (orchestration's `controller.db`,
  cti-pipeline's `cti.db`, the risk-score ledger) and for the document library: SQLite's online backup, an
  integrity check of the copy, one previous copy, lowest CPU and I/O priority, a last-run record per module.
  Off until `<module>_db_dump` is true (the document library needs `compose_app_export_timer` too,
  and refuses the one without the other). A dump that cannot be written to its target now fails that job only
  and keeps the last good one.
