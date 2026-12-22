---
summary: 'Detection checks: one harmless technique on one listed test guest, caught or missed by the SIEM, the score and the gaps.'
summary_of: outline:sha256:9087a23f6a3d38e9
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Detection checks

Does the SIEM alert when a known technique happens on a machine we own? `hnx exercise check` runs
**one** harmless technique on **one** listed test guest and waits (an hour by default) for the alert.

## The checks file (kept by the site)

```yaml
schema: hnx-detection-checks/v1
targets: []                      # empty: every run is refused
# - {name: range-a, address: 192.0.2.10}  # no-raw-endpoint: allow RFC 5737 documentation address
expect:                          # the engine rule ids the site claims for each check
  cron-file: ["100001"]
  dns-reserved: []               # claims none: must come out "missed" (the negative control)
manager: {ssh: ansible@siem.example.com, alerts_file: /var/ossec/logs/alerts/alerts.json}
```

## The checks

| Name | Technique | What it does on the target | What stays |
|---|---|---|---|
| `cron-file` | T1053.003 | a comment-only file in `/etc/cron.d`, 5 s | nothing |
| `systemd-unit` | T1543.002 | a comment-only unit file, never loaded or enabled, 5 s | nothing |
| `profile-script` | T1546.004 | a comment-only file in `/etc/profile.d`, 5 s | nothing |
| `dns-reserved` | T1071.004 | one lookup of a name under `.invalid` | nothing |

The commands are code, not settings. After each run the file is removed again and looked for.

## Who may be a target

On the list, a live guest record with that address, the tag `staging` or `range-target`, and no
protected tag (ADR-0064's set, plus `--protect-tag`; `--site` refuses
`scope.exclude.offensive` addresses). The script also stops unless the host's own name matches.

## Telling a test apart

Each run names its file or lookup `hnx-validation-<run id>`, so the alert says what it is. Nothing
is suppressed or muted. What that does not do: it does not lower a risk score or close an alert.
Check the claimed rules' levels against the site's paging level before the first run. The run also
logs in over SSH and uses `sudo`, which the SIEM may alert on.

## Run, score, gaps

```sh
hnx exercise check --checks checks.yml --guests guests/ --state ~/validation \
    --check cron-file --target range-a
hnx exercise report --state ~/validation
```

Verdicts: `caught`, `missed`, `seen_other` (the marker alerted only through a rule the site did not
claim), `blind` (no alert at all from the host), `not_run`, `not_yet` (could not measure). The last
three count neither way (a run across the alert file's daily rotation ends `not_yet` if it saw
nothing). `report` writes `gaps.json`: one entry per `missed` or `seen_other`, for
detection engineering; a later catch closes it. A person can overrule by reading the alert file.

## Limits

One job holds the wait: if it is stopped, the run has no result; run it again. It reads the
manager's current alert file, so it proves the manager alerted, not that the alert reached the lake
or the case store. Linux only. Nothing schedules it.
