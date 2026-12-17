---
group: Added
---
modules/risk-score: optional `expected_change` settings (role `risk_score_expected_change_*`, off by default): a file change that the site's own rollout explains gets no points when an apply record covers each host and the same change (path, activity, hash) was seen on at least two applied hosts; one unexplained finding in the hour keeps the points, and any failure leaves the score as before. Expected observations are stored with a mark (ledger schema 2; an older ledger is brought up when opened), listed by `hnx risk explain` under "expected change (no points)" and counted in the run summary. The reader needs `SELECT` on `soc.file_activity`. modules/vector README: the four classes that were said to have no pinned schema are pinned by the lake writer.
