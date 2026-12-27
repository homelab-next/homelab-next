---
group: Added
---
- `hnx modules replace` now does steps 6 to 9: `--switch` writes the switch as a change to review,
  `--rollback` the reverse change within the window, `--decommission` hands the old module to
  `hnx modules remove`, and `--close` marks it retired. Proved on fakes: no role here has the
  hooks yet. See docs/modules/replace.md.
