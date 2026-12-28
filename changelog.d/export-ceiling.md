---
group: Added
---
An export now goes only to a destination that may hold it (ADR-0040 decision 6, ADR-0033). Before the next `hnx modules replace` or `remove`, a site adds `export_destinations`, a list of `{path, ceiling, why}`: the directories exports are fetched into. Today every ceiling must be `red`, since no in-tree dataset declares a lower label. The key must be committed in the base the command reads (`--base`, or `remove --destinations-base`). Install this `hnx` version before adding the key: an older one refuses a site that has it. The S3, OpenBao and DNS zone adapters likewise export only with `export_ceiling: red` in the target's `config`. New checklist row X-14 reports each stateful slot's export and import as there, waived (`tools/slot_exports.yml`), broken or missing.
