<!-- SPDX-License-Identifier: Apache-2.0 -->
# agent-watch

Once a day, on the broker's guest: which agent asked the broker for something it was not given, how
often, since when, and what its grant does allow. Plain code, no model. It tells and does nothing else:
no network, no page, no change to a grant. The command, the findings and the rules:
[docs/agent-watch.md](../../docs/agent-watch.md).

## What a site sets

* The guest for the `watcher` host role: the one the broker runs on, with the runtime release
  (`hnx_runtime`) and the `broker` role applied first.
* `agent_watch_exclude_accounts`, required: the accounts of people the job never writes about, not
  even as a count. `[]` when there is nobody.
* Optionally `agent_watch_expected`: refusals that a test makes on purpose, each with its reason.
* A SIEM agent that reads `/var/log/hnx-agent-watch/findings.json` (JSON lines, every field a text
  that starts with `aw_`), and a rule for it: low and medium findings, never a page.

```text
ansible-playbook -i <inventory with --selection> modules/agent-watch/playbooks/install.yml
```

## Why it runs as the broker's user

Only that user may read the audit records, and this module opens them to nobody else. The unit then
takes the rest of the broker out of the job's sight. Of the broker's folders it sees the audit folder and
the manifest alone, both read only. The broker's state, key and secrets, its socket and its handlers'
sockets, the agents' data and the backups are hidden, and there is no network. The unit has its own
process view, so it cannot see other processes of its user; this needs systemd 257 or later, and the
role refuses an older one. A site that moved one of these folders sets `agent_watch_hidden_paths`.

## Proof after the install

Let a caller ask for an action it has no grant for, once. Then, as root on that guest:

```text
runuser -u hnx-broker -- /opt/hnx/bin/hnx agent-watch run --dry-run --day <today, YYYY-MM-DD> \
  --config /etc/hnx-modules/agent-watch/watch.yml
```

It prints exactly one finding for that caller and action, with count 1, and writes nothing. The timer
tells it after midnight UTC.

**Order matters once.** A SIEM agent may start at the end of a file it meets for the first time. The
install creates the findings file empty; have the agent follow it, with the rules in place, before the
first run. Then start `hnx-agent-watch.service` by hand: it tells the last 30 days, once.

## Hooks

`readiness` and `upgrade` prove that the installed release has the command, `health` that the timer is
armed and the broker's user can read the grants and the records. There is nothing to back up or to
restore: the day documents are derived from the broker's audit records. The findings file grows by a
few lines a day and is not rotated here.
