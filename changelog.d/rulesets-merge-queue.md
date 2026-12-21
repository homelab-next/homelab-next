---
group: Added
---
The repository's "Merge queue" ruleset is kept in git (`.github/rulesets/merge-queue.json`, recorded from the live API) and `hnx governance check --rulesets` compares it with the live one; tests cover an equal queue, a changed queue value and a queue that is live and not in git.
