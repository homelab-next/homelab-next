# The coordinator's two profiles (fictional example)

[ADR-0035](../../docs/adr/0035-coordinator-memory-is-a-folded-ledger.md), decision 1. Nothing runs
these: there is no timer and no broker grant. How the split works: [docs/agent.md](../../docs/agent.md).

| file | what it is |
|---|---|
| `coordinator.spec.yml` | the reader: holds the fleet ledger, reads reports, acts on nothing |
| `coordinator.context.yml` | the reader's context manifest |
| `coordinator-actor.spec.yml` | the actor: acts through the broker, reads nothing |
| `handoff.json` | the closed output the reader writes and the three actions it binds: a job, lesson proposals, the journal note |
| `*.md`, `*.prompt.yml`, `*.evals.yml`, `*.evals.script.yml` | charters, prompts and task evals |

The task evals run in `tests/agent/test_agent_coordinator.py`: these are not module agents (a
module may not grant its agent the broker), so `hnx evals` does not find them.
