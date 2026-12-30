---
group: Added
---
- `memory-files` gets `note`, `take-out`, `put-back` and `taken`: for a note a person approved, a
  block of a markdown memory file is removed, its text kept in a private store, and put back byte
  for byte. The notes hold ids only and nothing is filed or run by itself (ADR-0070, proposed). The
  hub's *Taken out* tab lists them.
