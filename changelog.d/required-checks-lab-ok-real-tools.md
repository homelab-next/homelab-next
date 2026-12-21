---
group: Changed
---
`.github/rulesets/main.json` lists `lab-ok` and `real-tools` as required checks (15 in all). Both report on every pull request and every merge-queue run (`lab-ok` always; `real-tools` is skipped by a job-level `if` only in the docs-only lane, which counts as passed), so neither can hang the queue. The pull request stays a draft and merges when the live ruleset is changed to match.
