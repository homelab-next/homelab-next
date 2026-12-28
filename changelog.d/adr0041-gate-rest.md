---
group: Added
---
ADR-0041 step 3, the rest of the gate: `tools/contract_check.py` and `hnx conform versions freeze` record a patch on each older major during an overlap; a new data type, field, enum member or constant is tagged in the protocol module's `SINCE` map and left out of the frozen versions before it; with `--base` a mutant deleted while a held version still runs its check is refused, and mutants run at every held version; a tagged field, method or exception that would break a caller of the older version is refused; `kw_only` and an exception's extra bases are frozen; a new minor or major larger than the change needs is reported, not refused.
