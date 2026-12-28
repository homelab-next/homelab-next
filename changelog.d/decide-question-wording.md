---
group: Added
---
decision questions (ADR-0055): `wording.lock.json` records every question's wording per version, written by `hnx decide questions lock`; `questions check` refuses a changed wording under the same version, a version that goes back, a missing entry, an entry without its file and a safety spec of the same name with other text, and with `--base REV` (run by CI's ratchets) a changed or removed old entry. A `measured` block now carries the `wording` hash it ran on (printed by `eval`), and a `live` question's recorded headline and macro-F1 must pass its own `pass_bar`.
