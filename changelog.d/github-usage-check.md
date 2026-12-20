---
group: Added
---
`hnx github-usage check --org ORG --included 300 --warn-at 0.5 [--json]` (docs/github-usage.md): the soft layer behind the organization's $0 GitHub budgets. It reads, read-only, the month's billing usage, the `action:billing` audit events and the private repository list. Any net charge, any budget update or delete, or a budget that is not a $0 hard stop is a high finding (exit 1); private-repository gross at or above half of the included amount is a warning (exit 0); an API error is "could not measure" (exit 2), never green.
