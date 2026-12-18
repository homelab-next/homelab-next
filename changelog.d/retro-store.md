---
group: Added
---
`hnx retro run`, `list`, `show`, `status`, `rule` and `ignore` (PRJ-076, second slice): the retro store in the lake's own `retro` schema (tables `indicator`, `sighting`, `run`, `ruling`; append only, TLP red, never a `soc` table), batch sweeps of a queue within a per-run statement and time cap and a per-day indicator cap (what does not fit stays queued and is counted waiting), one summary row for a noisy indicator, a `tables_short` mark when a table holds less than the window, and a person's rulings (the newest stands, nothing is edited or deleted). The shared lake client (`open_engine`) now takes an optional per-statement deadline, as the blue planner's `deadline_s`. See `docs/retro.md`.
