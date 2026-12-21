---
summary: "The GitHub usage check: the soft layer behind the $0 budgets, its three read-only endpoints, its rules, exit codes and what it cannot see."
summary_of: outline:sha256:ee95d155b1815ba3
---
# GitHub usage check

`hnx github-usage check --org ORG --included 300 --warn-at 0.5 [--month YYYY-MM] [--json]` is the
soft second layer behind the organization's $0 "stop usage" budgets (the hard layer, set in the
GitHub settings). It only reads. It is for a timer that tells the operator when the hard layer has
failed or been changed.

It reads three endpoints with a token that has `repo` and `read:org`: the month's billing usage
(`organizations/ORG/settings/billing/usage`), the organization audit log filtered to
`action:billing`, and the list of private repositories (a usage row does not say whether its
repository is private, and public repositories show a large gross that is fully discounted). The
token comes from `GH_TOKEN` or `GITHUB_TOKEN`; with neither set the check runs `gh api`.

| Finding | Rule | Level |
|---|---|---|
| Net charge | any usage row with a net amount above $0 | high |
| Budget changed | any `billing.budget_update` or `billing.budget_delete` event | high |
| Budget not a hard $0 stop | a budget event whose `target_amount` is not 0 or whose `budget_limit_type` is not `PreventFurtherUsage` | high |
| Included compute used | gross amount of private-repository rows (rows with no repository count too) at or above `--warn-at` times `--included` | warning |
| Could not measure | an API error (403, 404, 5xx, no network) or an unreadable answer | exit 2, never green |

A clean run prints `$0.00 charged, $0.00 of $300 included`: the net charge, then the private gross
against the included amount.

Exit codes: `0` clean or warnings only (a warning is for the notifier, not a failure; the timer reads
`--json` and its `status` of `clean`, `warning`, `high` or `could-not-measure`), `1` any high
finding, `2` could not measure or bad usage. This command uses `2` for "could not measure", not the
`>=100` of the other checks, because the operator asked for it.

A budget change the operator makes on purpose stays a high finding while its event is in the audit
log (180 days); acknowledge it by recording the change and the date where the timer is configured.
