---
group: Added
---
`hnx golden agents run|check`: golden tasks for agents (PRJ-042 step 11). A manifest names each agent's profile, suite and extra source files; `run` replays the suites through the gateway with the profile's own charter as the system message and writes `results-DATE.json` with digests of every source and the role's pins; `check` fails when a profile, charter, suite or model pin changed after the newest results, or those results failed or ran against a fake.
