---
group: Added
---
Workflow packs (schema 1.3): an action step may say `on_hold: drop`. It then only ever makes the call, and when the broker answers that an approval is needed the step ends `dropped`, with nothing filed and nobody asked. The default, `submit`, is unchanged. `docs/stackstorm.md` now has a table of what a live step ends as for each answer of the broker.
