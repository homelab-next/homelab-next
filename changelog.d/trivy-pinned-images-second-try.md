---
group: Fixed
---
Role `trivy`: the weekly scan of pinned images tries an image that could not be read once more, after all the others. Before, one transfer dropped by a registry failed the whole run.
