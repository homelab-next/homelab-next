---
group: Fixed
---
The coverage floor's part 7 no longer fails on `tests/workflows` alone: the suite has its own time budget (140 s, 280 s under coverage) instead of the 90 s default, which the workflow packs outgrew with every test green.
