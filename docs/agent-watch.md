---
summary: The daily job that turns the broker's refused requests into findings, one a caller, action and day; what it never writes, and refusals made on purpose.
summary_of: outline:sha256:6f92828ed137b09e
---
# Agent watch

`hnx agent-watch run --config FILE` reads the broker's audit records and its manifest, and writes one
finding for each caller, action and UTC day that the broker refused. It is plain code: no model is
called. It tells and does nothing else: it asks the broker for nothing, changes no grant, pages nobody.
Module: [`modules/agent-watch`](../modules/agent-watch/README.md), off until a site selects it.

## What becomes a finding

| The broker's reason | In words |
|---|---|
| `default-deny` | the broker knows no such action |
| `not-granted` | the caller has no grant for this action |
| `tier-exceeds-grant` | the action is above the tier of its grant |
| `unknown-caller` | the user who asked is not a caller of the broker |

A finding is **low**. It is **medium** for an unknown caller and for a caller that has no grant at all.
Every other refusal (a lane's rule, an approval that is missing) is counted by its reason in the day's
summary and is no finding. So is a person's decision on a request that the broker refused
(`approve:not-granted`): it says nothing about an agent.

It says who asked, for what, how often, the first and the last time that day, since when (the first
refusal in any day this job has judged), what the grant allows, and whether the grants allow it now.
The broker stops recording a peer that is refused too often; the count is then named as a minimum.

## What is never written

- **Arguments of a request**, and any other text of it.
- **An action name that is not in the manifest.** It is a text the caller chose, and an agent may read the
  findings later: the name would be a way to talk to it. All such requests of a caller are one finding a
  day, "(unknown action)", with their count. The name itself is in the broker's audit record only.
- **A person.** A caller that is not an agent is "not an agent". An account under `exclude_accounts` is
  dropped before anything is counted, also when it is the user on this host who asked. The setting is
  required, so that a site answers the question; it may be an empty list.

## A refusal made on purpose

A test that proves a refusal is listed under `expected`, with its caller, its action and the reason. It
is counted under its name in the summary and never becomes a finding. There are no patterns: a listed
caller that asks for another action is a finding.

## What it writes

- `days/<date>.json` in the state folder: the day's document, and the job's memory. A day that has ended
  is judged once. A day that was missed is judged later, up to `lookback_days` back (30), which is also
  how far the first run looks back.
- One JSON line per finding, and one summary line per day, appended to the findings file for the SIEM
  agent. Every field is a text that starts with `aw_`. A finding's `aw_id` is the same whenever the same
  caller, action and day are judged.

## When it cannot see

- A damaged record is counted and named by its file name (or line number), the rest of the day is judged,
  and the run exits 1. A record dated in the future is named the same way.
- A record that exists and cannot be opened keeps its day open: the next run judges that day again and
  tells only what is new.
- When the records or the grants cannot be read, or the run fails in a way it does not expect, it exits
  100, writes a line that says `could-not-measure`, and tries that day again next time.
- When the job did not run for longer than the look-back, the days it lost are named in one such line.
- A day without any record says `empty`.

None of these reads as "no agent was refused".

## Commands

- `run`: judge every ended day that was not judged. `--day D` judges one day, today included; what it
  tells is not told again after midnight. `--dry-run` prints the document and writes nothing.
- `check`: load the settings; `--read` also opens the grants and the records.
- `show [--day D]`: one day's document as text.

`audit` in the settings is the broker's audit folder, or a file with one JSON record per line or the
array that `hnx broker audit --json` prints. The settings are described in
`homelabnext/agent_watch/settings.py`. Limit: the broker sees only what is asked through it. What an
agent does with its read-only tool servers is not in these records.
