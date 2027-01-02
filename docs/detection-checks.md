---
summary: 'Detection checks and chains: harmless steps on listed or tagged test guests; caught or missed, and what a chain run refuses.'
summary_of: outline:sha256:2c2692de347ea7d0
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
| `udev-rule` | T1546.017 | a comment-only file in `/etc/udev/rules.d`, no rule in it, 5 s | nothing |
| `kernel-module-list` | T1547.006 | a comment-only file in `/etc/modules-load.d`, naming no module, 5 s | nothing |
| `ssh-refused` | T1110.001 | one sign-in as `claude` from the target to itself, with no key or password | the refusal in the logs |
| `dns-listed-name` | T1071.004 | one question for a listed name to your own resolver, recursion off | the question in the logs |
| `inline-python` | T1059.006 | `python3 -c` running `print(1)`, instant | nothing |
| `download-to-shell` | T1059.004 | `curl -s file:///dev/null | sh` in `sh -c`, instant | nothing |
| `interactive-shell` | T1059.004 | `bash -i -c` running `true`, instant | nothing |
| `decoded-to-shell` | T1140 | base64 `: x` piped to `base64 -d | sh`, instant | nothing |
| `staged-binary` | T1105 | `/usr/bin/true` in `/dev/shm`, run once and removed at once | nothing |
| `shadow-read` | T1003.008 | `stat -c %a /etc/shadow` in `sh -c`, permissions only, instant | nothing |
| `log-removed` | T1070.002 | a comment-only `.log` in `/var/log`, removed at once | nothing |

The commands are code, not settings. After each run the file and any folder made for it are removed
again and looked for (the paths go in on standard input, so that `sudo`'s log does not name them). A file check asks whether a change that lasts five seconds is seen: a folder
that the SIEM agent only scans on a schedule will read `missed`.

The command checks (`inline-python` through `log-removed`) test rules over process and file-removal
records rather than a five-second file watch. They run as root through `sudo` like the others,
because this project's audit rules record only what root executes in a login session (so
`shadow-read` only checks `/etc/shadow`'s permissions with `stat` and never reads its content).
They need the Linux audit daemon (`auditd`) on the target recording those executions and forwarding
the records to the SIEM. Each carries its marker as an argument of its own, because the audit record
encodes an argument with spaces and the SIEM may then leave it out. Without that audit stream, the
commands still run harmlessly and the check comes out `missed` (or `blind` if the host sends nothing
at all). For `staged-binary`, a site's rule for a program started from a world-writable folder
after a sign-in may be at paging level: look at its level first.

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

## Running a chain

`hnx exercise run` runs a short, reviewed list of harmless local steps on practice machines through
the emulation server (module `caldera`; [ADR-0064](adr/0064-run-emulation-chains-only-on-tagged-range-guests.md)).
It does not ask the SIEM anything: the run record is scored afterwards, from the lake (below).

```yaml
schema: hnx-exercise-chain/v1
id: range-basics
title: Two local steps on a range guest
step_timeout_seconds: 60          # 5 to 600
run_timeout_seconds: 600          # 30 to 3600
steps:                            # 1 to 10
  - ability: bd527b63-9f9e-46e0-9816-b8434d2b8989   # "Current User", on the allow list
    technique: T1033
    tactic: discovery
    platform: linux
    local_only: true
  - define:                       # your own step: a fixed command and its cleanup
      name: comment-only marker file
      command: printf '# hnx exercise' > /tmp/hnx-exercise-marker
      cleanup: rm -f /tmp/hnx-exercise-marker
    technique: T1074.001
    tactic: collection
    platform: linux
    local_only: true
```

```sh
export HNX_CALDERA_KEY      # set from your secret store, or use --key-file
hnx exercise run --chain range-basics.yml --guests guests/ --site site.yml --state ~/runs \
    --server "$EMULATION_URL" --group range --target range-a   # http://host:port of the server
```

The stock abilities allowed are read-only discovery ones, listed in `homelabnext/exercise/chain.py`.
`local_only: true` is the reviewer's statement; the tool cannot prove what a command does. A command
is one line of plain ASCII with no `#{`, so the server puts nothing into it.

What happens, in order:

1. The chain file is read; anything unknown, not allowed or without a cleanup refuses it.
2. The target guard passes the named guests (tag `range-target`, live, isolated, not protected, not
   excluded, fresh inventory).
3. The group's agents are read. Each must be on exactly one named guest (every address it reports),
   be trusted and able to run every step; every named guest needs one. No agent anywhere on the
   server may sit on a protected guest.
4. The server must be the pinned release and its stock abilities unchanged.
5. The operation is created **paused**, and its agents are checked again. Any new agent refuses the
   run and the operation is deleted.
6. It is started and watched, with the step and run limits. An agent that appears later stops it.
7. However it ends (limit, failure, Ctrl-C, SIGTERM), the tool waits for the server to report each
   cleanup done, then writes the run record. Progress and `NEEDS A HAND` lines are printed as
   they arise. A call to the server is given up after 30 s or 8 MiB.

The module's server has no TLS, so a plain `http://` address inside the isolated range is accepted
with a warning that the API key crosses the network unencrypted.

| Exit | Meaning |
|---|---|
| 0 | every step ran and succeeded, and every cleanup is confirmed |
| 1 | the run was started (or found not paused) and did not complete; the server shows it over and its cleanups done |
| 2 | refused, or nothing could be started |
| 3 | a cleanup, or the end of the operation, is not confirmed; the `NEEDS A HAND` lines say what |

Each `NEEDS A HAND` line names the machine or machines, and either the step and the command to run
there, or the operation to look at.

`--notify notify.yml` (`domain`, `topic`, `token_file`, `ceiling`) posts a notice when the run
starts and when it ends. If the start notice cannot be sent, nothing is run. Without the option
nothing is posted.

One run at a time on the host running the command. No option skips a check. A killed process
(`kill -9`, power loss) cleans nothing: look at the operation on the server.

## Scoring a run

These commands read the run record and the lake, never the emulation server or the SIEM. Nothing
schedules them.

```sh
hnx exercise score --config exercise.yml --record ~/runs/RUN_ID.json
```

```yaml
lake:                     # purple tables are written through catalog, events read through read_catalog
  domain: example.com
  warehouse: lake
  catalog: lake
  credential_file: /etc/hnx-exercise/lake-password   # owner-only
grace_minutes: 10         # how long after a step a finding still counts
clock_slack_s: 5          # how long before a step it counts, for clocks that differ (0 to 60)
settle_minutes: 30        # how long after the window before a step is judged
```

```
run 20260301T120000Z-ab12cd34, chain range-basics, scorer 3
step technique  target          verdict    basis   detections
1    T1033      range-a         caught     exact   det:example-current-user
2    T1057      range-a         missed
3    T1083      range-a         blind
1 caught, 0 seen_other, 1 missed, 1 blind, 0 not_run, 0 not_yet
```

| Verdict | Meaning |
|---|---|
| `caught` | a finding named the technique (`exact`, or `related`: the same parent technique) |
| `seen_other` | the host alerted, but nothing named the technique |
| `missed` | the host was sending, also after the window, and nothing alerted |
| `blind` | not measured, with the reason: the host sent nothing in the window or after it (a person can rule it, for example when the machine was switched off), the step did not finish, only another form of the host's name has a finding or events, or a finding cannot be told apart from a later step's |
| `not_yet` | `settle_minutes` have not passed since the window's end: score again later |
| `not_run` | the step did not run |

Only `caught`, `seen_other` and `missed` are measurements. Every finding counts for one step: of
the steps whose window covers it, the one naming its technique (exactly, else the same parent),
else any; of several, the latest started. An earlier step that lost a finding it matched as well,
and has none of its own, is `blind`, not `missed`.

Make the guest's name and the sensor's name the same (case aside): `range-a` and
`range-a.example.com` are not. A finding under the exact name stands, and the other form is only
noted. Without one, a finding under the other form makes the step `blind`, and so do raw events
under the other form when the exact name sent none. An IP address has no other forms.

The rows go to `purple.exercise_run` and `purple.exercise_step` (`kind: exercise`, TLP red), apart
from the live tables. Scoring a run again replaces its rows, but never turns `caught`,
`seen_other` or `missed` into `blind` or `not_yet` (raw events age out of the lake) without
`--replace-measured`. A lake that cannot be read gives no verdict (exit 100). A second scorer of the same run
on the same host exits 1; do not score one run from two hosts at once. A run whose scoring broke
off is reported as incomplete until it is scored again.

A person can overrule, any time; the scorer's verdict stays beside the ruling:

```sh
hnx exercise rule --config exercise.yml --run RUN_ID --step 2 --verdict caught --reason "seen in the SIEM"
```

```
run 20260301T120000Z-ab12cd34 step 2: ruled caught by alice
```

After a run is scored, for each `missed` or `blind` step (the ruling decides, when there is one):

```sh
hnx exercise propose --config exercise.yml --record ~/runs/RUN_ID.json --out ~/proposals
```

```
step 3 T1083 not measured, blind: the host sent no raw event in the step's window
step 2 T1057 missed: draft rule det:drill-t1057-1a2b3c4d-2, lint and fixtures passed; read the files before sharing them (~/proposals/RUN_ID-step2)
step 3 T1083 blind: telemetry fix (~/proposals/RUN_ID-step3)
```

With no process event of the step in `soc.process_activity`, the proposal is a telemetry fix.
Otherwise the folder holds a draft Sigma rule, must-fire fixtures (the step's events) and
must-not-fire fixtures (the earlier events of the host that the rule also matches, secrets
replaced by `REDACTED`; one made-up event when none does), and `proposal.md` says whether lint and the
fixture runner passed. The draft is tested against the events as the lake holds them; if it would
not match them (a command over 1000 characters, or with a newline, tab or control character), no
rule is drafted and `proposal.md` says why. The draft matches only what the drill ran. It is
loaded nowhere: a person moves it into a detection root.

`proposal.md`, the rule and the must-fire fixtures hold the command as it ran, secrets included.
The folder is owner-only (0700, files 0600). Redaction covers the must-not-fire fixtures only and
cannot know every form of a secret: read every file before publishing any of it.

The exercise's own findings are real findings in `soc.detection_finding`: counts read from that
table still include them.

## Limits of `check`

One job holds the wait: if it is stopped, the run has no result; run it again. It reads the
manager's current alert file, so it proves the manager alerted, not that the alert reached the lake
or the case store. Linux only. Nothing schedules it.
