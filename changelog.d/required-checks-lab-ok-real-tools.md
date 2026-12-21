---
group: Changed
---
`.github/rulesets/main.json` lists `lab-ok` and `real-tools` as required checks (15 in all). Both report on every pull request and every merge-queue run (`lab-ok` always; `real-tools` is skipped by a job-level `if` in the docs-only lane, or when the `lane` job itself fails, which `test-ok` then catches), so neither can hang the queue.
