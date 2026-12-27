---
group: Added
---
- The `dns`, `detections`, `object-store`, `idp`, `events` and `orchestration` contracts have an
  optional export and import (feature `portable`; `orchestration` 1.2, the others 1.1). The `idp`
  export is encrypted for a named recipient. An import keeps the revocations, a fleet stop, ended
  runs and dead letters the store holds. The TLP check on an export's destination is missing,
  because nothing declares a destination's ceiling yet.
