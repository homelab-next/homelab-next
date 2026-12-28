<!-- SPDX-License-Identifier: Apache-2.0 -->
# agent-facts: read-only facts about the agent fleet

`hnx facts mcp` (`homelabnext/facts_mcp.py`) answers the counts a project-manager agent and a tasking-queue
agent would otherwise work out by reading hundreds of files. **Off by default.**

| Tool | Answers | Reads |
|---|---|---|
| `schedule_facts(section?)` | profiles against the run schedule, agents with no real run or whose last one failed, queue, guests per node | repository mirror, controller |
| `board_summary(since?)` | open cards, and cards added or closed since a date, without their text | repository mirror (`agent_facts_board_file`) |
| `proposal_scorecard(since?, min_sample?)` | adjudication verdicts per agent; `flag` = contradicted at twice the fleet rate or more | snapshot `agents/findings/adjudication/`, repository |
| `proposal_duplicates()` | rule ids in the titles of two open proposals, or of an open and a decided one | snapshot `proposed/`, `human/{approved,completed,denied}/` |
| `fleet_record(section?)` | who works on what, what is blocked and who has to act, what was handed over: ids, fixed words and times | the file of [`hnx orchestration fleet-record`](../../docs/orchestration-telemetry.md) on this host (`agent_facts_fleet_record_file`) |
| `stale_tasking()` | open tasking items a finding already cites as resolved; approved proposals an open `HOLD` names | snapshot `tasking/queue.md`, `agents/findings/`, `agents/state/`, `human/approved/` |

A source that cannot be read is an error, or is named in `not_measured` when the rest could be answered; it is
never an empty answer. A fleet record whose newest source was read more than 30 minutes ago is such an error.
`proposal_scorecard`, `proposal_duplicates` and `stale_tasking` give candidates to judge: the server changes nothing (tasking changes go through [`hnx tasking mcp`](../../docs/mcp-tasking.md)).

## What the overlay adds

- the selection of `agent-facts` with its `server` role on the guest that holds the vault snapshot, the
  repository mirror and the agents;
- `agent_facts_enable: true` and the values of `roles/agent_facts/defaults/main.yml` (address, port, vault
  root, repository paths, controller URL, `agent_facts_groups`, `agent_facts_callers`). The unit reaches literal
  addresses only, so the controller URL names one (listen address or `agent_facts_ip_allow`), and no source may
  sit in a home directory;
- the secret `agent-facts/read-token`, and its sha256 in the controller's tokens file as a caller of scope
  `read` and no other;
- the vault folders above must be in the snapshot: some vault lane has to read them;
- optional: `agent_facts_board_file` (the kanban register, needed by `board_summary`) and
  `agent_facts_names_file` (`aliases: {short: full}`, `replaced: [name]`; a replaced agent's verdicts
  count for nobody), both paths in the repository; `agent_facts_fleet_record_file` (absolute, needed by
  `fleet_record`; its group goes into `agent_facts_groups`);
- for each agent that uses it: a controller MCP catalog kind (url and address) and a grant in its profile.

## Health

`health` runs `hnx facts mcp --config <settings> --check` as the service account, then that the unit is
active. The same check is the criterion `agent-facts/every-source-measured`
([checks/facts-sources.py](checks/facts-sources.py)).

| Exit | Meaning |
|---|---|
| 0 | every granted tool measured its sources |
| 1 | a source answered and a fact is missing (a vault folder or `tasking/queue.md`, a repository file or its entries, the fleet record) or the fleet record is older than 30 minutes |
| 2 | bad settings |
| 100 | a source could not be asked (unreadable snapshot or note, repository ref or object, controller, a source the fleet record could not read, even when the record is then old or undated), or answered with what cannot be read as one (an oversized `tasking/queue.md`, a link or folder where a file is expected) |

Its positive control is [fixtures/stale-record](fixtures/stale-record/input.json): a fleet record three hours old.

## Lifecycle

No data of its own: nothing to back up, export or restore. `remove` (or `agent_facts_enable: false`) stops
the unit and deletes it, the settings and the token.
