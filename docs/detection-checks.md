---
summary: 'Detection checks: one harmless technique on one listed test guest, caught or missed by the SIEM, the score and the gaps.'
summary_of: outline:sha256:b7aa3d9326e968ef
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
# only for dns-listed-name; RESOLVER_IPV4 stands for your own resolver's private address
listed_dns: {name: listed.test, resolver: RESOLVER_IPV4, sensor: sensor-a}
```

## Several listed names

`listed_dns` may instead be a list, one entry per name you want proven. Each entry claims its own
rules, so `expect` then has no `dns-listed-name` line:

```yaml
max_level: 11                    # a run whose stated level is higher needs --allow-high-level
listed_dns:
  - {id: first, name: listed.test, resolver: RESOLVER_IPV4, sensor: sensor-a, expect: ["100002"],
     level: 8, single_results: true}
  - {id: loud, name: listed.example, resolver: RESOLVER_IPV4, sensor: sensor-a, expect: ["100003"],
     level: 12}
```

- `id` is a short slug. One run asks for one name: `--check dns-listed-name --entry loud` (the
  entry may be left out while there is only one). Results, `report` rows and gaps are kept per
  check, entry and target.
- `single_results: true`, on one entry at most, keeps that entry's results under the key the single
  mapping used (no id), so they go on from the old ones. Set it on the entry that holds the old name.
- `level` is **what you write**: the tool does not read your rules, so keep it in step with them.
  `max_level` is the file's, or an entry's own, which wins. Where a limit applies, an entry without
  a `level` is refused (the whole file); with no `max_level`, nothing is limited. The single
  mapping may carry both keys too.
- The one-hour wait holds per entry, and between entries that claim a rule in common.

## The checks

| Name | Technique | What it does on the target | What stays |
|---|---|---|---|
| `cron-file` | T1053.003 | a comment-only file in `/etc/cron.d`, 5 s | nothing |
| `systemd-unit` | T1543.002 | a comment-only unit file, never loaded or enabled, 5 s | nothing |
| `profile-script` | T1546.004 | a comment-only file in `/etc/profile.d`, 5 s | nothing |
| `dns-reserved` | T1071.004 | one lookup of a name under `.invalid` | nothing |
| `user-shell-start` | T1546.004 | a new home folder holding a comment-only `.profile`, 5 s; no account | nothing |
| `authorized-key` | T1098.004 | a new home folder holding a comment-only `authorized_keys` (no key), 5 s; no account | nothing |
| `service-env-file` | T1574.006 | a comment-only file in `/etc/default`, read by no service, 5 s | nothing |
| `ssh-refused` | T1110.001 | one sign-in as `claude` from the target to itself, with no key or password | the refusal in the logs |
| `dns-listed-name` | T1071.004 | one question for a listed name to your own resolver, recursion off | the question in the logs |

The commands are code, not settings. After each run the file and any folder made for it are removed
again and looked for (the paths go in on standard input, so that `sudo`'s log does not name them). A file check asks whether a change that lasts five seconds is seen: a folder
that the SIEM agent only scans on a schedule will read `missed`.

**`ssh-refused`.** The run stops (`not_run`) if the account exists or if sshd did not answer
"Permission denied". The source is a loopback address made from the run id: that is how the alert
is told from any other, and anything that punishes a failed sign-in by address punishes an address
nobody else uses. Read your sshd and brute-force settings before the first run all the same.

**`dns-listed-name`.** The name asked for is `hnx-validation-<run id>.<listed name>`, so the rule has
to match subdomains. The alert is read from the `sensor` agent, not from the target, so the sensor has
to see the traffic between the target and the resolver. The packet has "recursion desired" off, and the
resolver has to be a private IPv4 address. **Check before listing a resolver that it honours that
flag:** an authoritative or recursive server such as Technitium refuses a non-recursive question for a
name it does not host, while a plain forwarder may pass it on. The result's `answer` shows the reply
(`rcode=5 answers=0` is a refusal); your resolver's or sensor's log shows whether anything went on to
another server. A rule with an hourly threshold would not alert twice, so a second run on the same
target within an hour is refused (per `--state` folder).

## Who may be a target

On the list, a live guest record with that address, the tag `staging` or `range-target`, and no
protected tag (ADR-0064's set, plus `--protect-tag`; `--site` refuses
`scope.exclude.offensive` addresses). The script also stops unless the host's own name matches.

## Telling a test apart

Each run names its file or lookup `hnx-validation-<run id>`, so the alert says what it is (for
`ssh-refused`, only the source address, which the result's run id gives). Nothing
is suppressed or muted. What that does not do: it does not lower a risk score or close an alert.
Check the claimed rules' levels against the site's paging level before the first run. The run also
logs in over SSH and uses `sudo`, which the SIEM may alert on.

## Run, score, gaps

```sh
hnx exercise check --checks checks.yml --guests guests/ --state ~/validation \
    --check cron-file --target range-a
hnx exercise check --checks checks.yml --guests guests/ --state ~/validation \
    --check dns-listed-name --entry loud --allow-high-level --target range-a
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
