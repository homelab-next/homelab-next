---
group: Added
---
`hnx orchestration agent-answers` makes one record of what several agents found: `runs` takes `--agent` several times and `record` takes `--findings AGENT=DIR` for each. A note is still judged only against the runs of its own agent, and the newest 40 runs are kept across all of them. When one agent's folder cannot be read, the others' answers are still written and the command exits 1. A record of one agent is as before; a record of several needs a status hub of this version, so update the hub first.
