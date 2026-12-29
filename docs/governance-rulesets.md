---
summary: 'Rulesets kept in git and hnx governance check --rulesets: the files, what the check compares, its exit codes.'
summary_of: outline:sha256:beef2d41e8db269c
---
# Rulesets as code and the drift check

ADR-0046 decisions 2 and 7. The branch ruleset of this repository is kept in git, in the GitHub
REST API's own format, and a read-only check compares it with what GitHub holds.

- `.github/rulesets/main.json`: exported from the live ruleset "Main" (name, target, enforcement,
  conditions, rules, bypass_actors). It has no bypass actor, and nobody is to be added.
- `.github/rulesets/merge-queue.json`: the repository's "Merge queue" ruleset (the queue rule only: squash,
  at most 2 entries built at once, 5 merged together, all-green grouping, 60 minute check timeout), recorded
  from the live API on 2026-12-21. The check reads every `*.json` here except `org-*`, so it covers it
  with no code change; a changed queue value is one line of output.
- `.github/rulesets/org-required-workflows.json`: the desired organisation ruleset that requires
  `pr-guard.yml` from `main`. A file only, never applied by the check. It is unverified whether the
  organisation's plan offers the "require workflows" rule; the file says so in its `_comment`.
  Remove that field and set `repository_id` before applying it (the operator does). Organisation-wide
  rule sets were dropped on 2026-12-29 (ADR-0046); the file stays for whoever wants them.

## The check

```
hnx governance check --rulesets [--repo OWNER/NAME] [--dir .github/rulesets]
```

It reads the live rulesets with `gh api` (GET only; the token is `gh`'s own) and prints one line per
difference: a required check missing or extra, a changed enforcement, target, name or conditions, a
rule added or removed, a changed rule parameter, a ruleset live and not in git (or the reverse), and
every bypass actor, live or in git.

| Exit | Meaning |
|---|---|
| 0 | live equals git and no ruleset has a bypass actor |
| 1 | at least one difference (one line each) |
| 2 | could not measure: an API error such as a 403, an unreadable or empty `--dir` (never green) |

GitHub leaves `bypass_actors` out of its answer for a login that may not see it; that is exit 2, never "no bypass actor".

Files named `org-*.json` are not repository rulesets and are skipped. Tests run it against recorded
responses (`tests/fixtures/rulesets/`) through a fake `gh`.
