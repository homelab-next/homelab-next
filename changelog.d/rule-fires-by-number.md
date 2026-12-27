---
group: Fixed
---
defence graph: `blue.rule_coverage` counts a rule's firings of 30 days by its rule numbers (`finding_uid`) as well as by its name, each finding once. A rule whose numbers were not seen now reads 0, not null.
