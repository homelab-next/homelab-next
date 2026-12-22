---
group: Fixed
---
The `checks.run`, `checks.probe` and `container.triage` handlers take their interpreter from the installed runtime's command instead of the system `python3`, which has no `homelabnext` on a runtime install; a missing interpreter or package is named in the answer (`checks`) or on stderr (`container.triage`).
