---
group: Added
---

- `hnx secrets drill run|verify` proves a rotation and the way back on secrets made for it (`drill/...`, or the gateway
  key of a drill's own registry row), and
  writes a dated record that `hnx secrets audit --metadata --drills` judges (ADR-0045 step 14).
  Off until the spec lists `drill:`. A name is drilled only when a drill created it, no other
  registry row (`drill_rows:` lists the drill's own) and no file of the site uses it, and nothing is
  destroyed before the current value is accepted.
- `hnx secrets rotate --back` typed again changes nothing, never takes a version it has left, and
  keeps each value's date. A transitional exception's days count from the first commit that excepted
  one of its names, and `*` alone is refused. `--force --reason` is always recorded.
