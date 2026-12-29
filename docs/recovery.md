---
summary: 'Break-glass procedures, encrypted copies, the start order, the UPS shutdown plan, checks of dumps and drills.'
summary_of: outline:sha256:13da0bda84cb76aa
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Recovery and break-glass procedures

These are the steps a person follows when the lab cannot run itself: after a cold start, when
the secret store needs a repair, or when the normal way in is gone. They are generic. Who holds
what, and where, is written in your own overlay and never in this repository (ADR-0042
decision 6).

Two rules apply to every procedure here:

- A person does each step, at a console. Shares, root tokens and break-glass keys are never
  typed into an agent, the broker, a chat or a CI job, and no agent holds any of them.
- Write down each exercise (the date, who, which procedure, the result). F-13 reads that record.

## What you need before you start

- The unseal shares: `N` shares exist and any `T` of them (the threshold, set at
  initialisation) unseal the store. Each holder keeps a share offline, on paper and in a
  password manager the lab does not host. At least `T` shares are kept away from the lab's
  premises.
- The break-glass SSH key and the password for the break-glass account's sudo.
- The off-site encryption key and the off-site provider's admin credential.
- The overlay's age identity.

These all sit in the same custody. The overlay says who holds which and where.

Every `bao` command below needs to know which server to speak to and how to trust it:

```sh
export BAO_ADDR=https://<secret store>:8200 BAO_CACERT=ca.pem   # with an ACME certificate, leave BAO_CACERT unset
```

`ca.pem` is the authority that signed the server's certificate. In procedure 4 the address is the
new instance's.

## 1. Unseal after a cold start

The secret store starts sealed. It does not unseal itself, by design.

1. Check the store is running and sealed: `bao status` shows `Sealed true`.
2. Collect `T` holders, or their shares, at one console.
3. Enter one share per command: `bao operator unseal`. The prompt hides the value.
4. After the last one, `bao status` shows `Sealed false`. Stop; do not continue past `T` shares.
5. If a share is refused, check it was typed whole and belongs to this store. A wrong share of
   the right form is counted like a good one; the refusal then comes at the `T`-th share, and the
   count starts again from nothing. Enter `T` shares again, with another holder's in its place.
6. Clear the terminal history of the session and close it.

Services that need secrets wait for this step; `hnx recovery order` shows it as a manual gate.

**In lab-in-a-box.** The default lab runs the store in dev mode, unsealed from the start.
`compose/lab-in-a-box/smoke.sh --server-secrets` runs it in server mode (`server-secrets.yml`):
`server_secrets.py` initialises it with 3 throw-away shares at a threshold of 2, checks that one
share leaves it sealed, and revokes the initial root token. The nightly cold-start and power-cut
runs use it, so the restart has to unseal before the next tier starts and read back what was
written. The shares stay in that process's memory, so a lab left up with `--keep` cannot be
unsealed after a restart: remove its volume. These runs test no root token from the shares and no
snapshot restore; one rehearsal does all of it with this profile's configuration and code, without
containers (`tests/roles/test_secret_store_rehearsal.py`).

## When the power fails: the UPS plan

Each host a UPS feeds shuts itself down, in an order made from the site's `power` section and
the start order, and never another host (ADR-0042 decision 9). Nothing is switched on by
default, and switched on it is a dry run ([module ups](../modules/ups/README.md)).

```sh
hnx recovery ups plan --registry services.yml --guests guests --site site.yml \
  --monitor ups-a=host-a --out plan.json
```

**Order.** Hosts stop in reverse start order: what starts first stops last. Hosts that start
together form a wave, and each wave waits for the one before. The host that runs the UPS's
monitor is last, and waits (at most 5 minutes) for the others to leave its upsd. On each host:
first the stop file of every fleet-stop point on it (see below),
then its guests,
which the hypervisor stops in the reverse of their start order, then itself.

**Stop files.** The controller, the gateway and the broker each have one. The plan finds them in
the registry: a row says where with `fleet_stop_dir`, the directory its role's
`*_fleet_stop_dir` setting names (empty: the stop is off), and the three roles refuse a setting
that disagrees with the row. A point in a VM or container gets a runner there that writes the
file and nothing else.

```yaml
inference:                    # the gateway's row
  capability: inference
  host: apps-a
  fleet_stop_dir: /etc/hnx-fleet-stop
```

A controller row without the field is taken to use the default, `/etc/hnx-fleet-stop`; where its
stop is off, write `fleet_stop_dir: ""` on the row, or the plan counts on a stop nobody reads. A gateway
or broker row without it is not placed (an `inference` row may be a model server): the plan names
the service and what to add. A broker or gateway with no registry row is not seen at all.
`--stop-point MACHINE=PATH` (the file, not the directory) replaces everything the registry places
on that machine, and the plan names what it replaced.

**Never planned**, and named in the output: a machine no UPS feeds, a network device, a
machine on a UPS that is not read through NUT, and a machine fed by two UPSes.

**Triggers**, each on two polls, none while on line:

| Trigger | Default |
|---|---|
| on battery this long | 600 s |
| `battery.runtime` below this, only when the number counts down | 300 s |
| low battery (`LB`), unless the reported charge is above its low mark (30 when none) | |
| the monitor's forced shutdown (`FSD`) | |

Some units report a fixed nominal runtime while the battery lasts much longer, and raise `LB`
from it. A runtime that has not counted down twice on battery (the step away from the on-line
value not counted) is not used, and `LB` with a high charge is not either; the log says so. A
missing value is unknown, not zero. During a self-test (`CAL`, `TEST`) only `FSD` counts.

The monitoring host's own `upsmon` still acts on `LB`. A unit with a fixed runtime needs NUT's
own `ignorelb` with a charge limit there: [role nut_ups](../ansible/roles/nut_ups/README.md),
`nut_ups_ignorelb_charge_percent`.

A poll that fails is not a trigger. Once on battery has been read twice, the time on battery
goes on counting while upsd cannot be read. A host that loses upsd before that does not shut
down by itself: keep the network and the monitoring host on the UPS. A return to line power
stops a shutdown under way at the next step and says what was done.

**After power returns.** A host that was halted while the UPS never dropped its output does not
come back by itself: power each one on. The stop files keep the agents stopped until a person
removes each by hand, as root (`hnx recovery ups plan` lists them), and starts the fleet.
Nothing removes a stop file or starts the fleet by itself. Guests start in the start order
below, behind each guest's `on_boot`.

**Limits.** `nut_ups`'s own monitor on the monitoring host still shuts that host down on low
battery, as before and without the runner's order; its guests' stop files may not be written
first. The order of the runner's unit before the guests' unit (`pve-guests.service`,
`libvirt-guests.service`) has not been tried on a real host. A dry run on real hardware is the
only proof that a unit's readings are what the triggers expect; this has not been run on one.

## The start order

`hnx recovery order` says what starts after what when the whole lab was off. It reads the files
you already keep; nobody writes the order by hand. The command starts nothing. A person follows
the order, and the Terraform render, when asked, gives each guest its place in it
([start order](compute-model.md#start-order-terraform-proxmox)). The UPS plan does not use it
yet.

```sh
hnx recovery order --registry services.yml --guests guests --site site.yml \
  --selection modules.yml --modules modules
```

Leave an input out and the output says what is missing from the order. Repeat `--modules` for
each module directory. `--json` prints `boot-order.json`, `--out FILE` writes it, and
`--out FILE --check` fails when the file is out of date. Exit 0: an order. Exit 1: a cycle, a
refused input or drift. Exit 2: a usage error or an input that cannot be read.

How to read it:

- Start tier 1, then tier 2, and so on. Members of one tier can start together. Go on when the
  health check beside each service passes. Where none is declared, look yourself.
- `host:` is a machine (router, switch, hypervisor, guest); `svc:` is a registry row. The router,
  switches and physical storage come first. A registry host counts as one of these by its `role`
  (`router`, `switch` or `storage`) or as a router or switch of the site file; a virtual machine
  never does.
- A retired guest is not started. A service or guest still placed on one, or a `placement.node`
  that no file declares, is refused by name.
- `BY HAND` is a step only a person can do. After the secret store starts, the operator and the
  share holders unseal it at a console (procedure 1) before the next tier.
- `unresolved` is something a row needs that no primary row provides. The order does not wait
  for it, so check it yourself.
- A module that requires something but has no registry row is not ordered, and a row no module
  can be tied to gets none of its requirements. Notes say so, in the output and in
  `boot-order.json` (`notes`), which also names the inputs the run was not given.

The lab-in-a-box rehearses this order every night, after a clean stop and after a kill
([the cold start](architecture.md), `smoke.sh --cold-start` and `--power-cut`; a pull request does not run them). It rehearses the
reference stack, not your lab.

A cycle means two or more things each wait for the other, and there is no order. The output names
the cycle and why each edge exists. To break it, pick the row that can really start without the
other and declare it on that row in `services.yml`:

```yaml
start_without:
  - capability: secrets
    reason: serves its zone file until the secret store is unsealed
    degraded: serves-static   # or queues, or refuses-until-ready
```

The capability is one of the row's `upstreams`, or `secrets`, `idp`, `auth-proxy` or `dns`. If a
module's requirement is none of these, add it to the row's `upstreams` first. A row behind a
sign-in (`auth: idp`), the auth proxy, and a row's edge to `secrets` (a `dns` row excepted) may
only say `refuses-until-ready`. Declare what the service does today, not what would be convenient.

## 2. A root token for a repair, and its revocation

Use this only when no normal policy can do the repair. The initial root token was revoked
after bootstrap, so a new one is made from the shares. `bao operator generate-root` cannot do
this: without a token the server answers `permission denied`. The way is the admin socket.

1. Follow [A new root token (the admin socket)](../ansible/roles/openbao/README.md#a-new-root-token-the-admin-socket):
   switch the socket on, restart and unseal (procedure 1).
2. Start a generation over the socket. Note the nonce and the one-time password.
3. Each of `T` holders enters a share with the nonce. The last answer holds an encoded token.
   Decode it on the console with the one-time password, as that section shows.
4. Set the token on the console: `read -rs BAO_TOKEN; export BAO_TOKEN`. Then check that it is
   the one in use: `bao token lookup` must show `policies [root]`. Without a token set, every
   call says `permission denied`, a revocation too, and the root token stays live.
5. Do the repair, nothing more.
6. Revoke it at once: `bao token revoke -self` must answer `Success`. Then, with the token still
   set, `bao token lookup` must fail with `permission denied`. Now `unset BAO_TOKEN`, and switch
   the socket off again.
7. If you must abandon a generation, on the host:
   `sudo curl -s --unix-socket /run/openbao/admin.sock -X DELETE http://local/v1/sys/generate-root/attempt`.

Never leave a root token in a file, a variable or shell history.

## 3. Rekey

Rekey when a holder leaves or loses a share, and at least once a year (the shares have a
`max_age` of 365 days, ADR-0045 decision 11). It needs a token: a root token (procedure 2), or
one whose policy grants `read` and `update` on `sys/rotate/root/*`. The older operator command,
`rekey`, does not work: the server answers `unsupported operation`.

1. Set the token on the console: `read -rs BAO_TOKEN; export BAO_TOKEN`.
2. Start: `bao operator rotate-keys -init -key-shares=N -key-threshold=T`. Note the nonce. If it
   answers `rotation already in progress`, an earlier one was left unfinished: end it with
   `bao operator rotate-keys -cancel`, then start again.
3. `T` holders each run `bao operator rotate-keys -nonce=NONCE`, with the token set, and enter a
   current share at the hidden prompt.
4. The new shares print once, after the last one. Hand each to its holder at the console; do not
   copy them anywhere else.
5. Test the new set: `bao operator seal`, then `bao operator unseal` once per holder with `T` of
   the new shares (procedure 1). The old shares no longer open this store.
6. Revoke the token: `bao token revoke -self` must answer `Success`. It outlives the rotation, so
   it is live until you do. Then `unset BAO_TOKEN`.
7. **Keep the old shares** until a snapshot newer than the rotation exists and was checked
   (procedure 4, with the new shares): an older snapshot opens only with the old ones. Then
   destroy them, paper and password-manager entries.
8. Update the overlay's record of who holds which share, and record the exercise.

## 4. Restore a snapshot

A snapshot is a raft snapshot of the secret store, taken by the snapshot principal. That
principal can read the snapshot path only.

1. Restore into a new instance in the restore zone, never over the running store, unless the
   running store is lost.
2. Check the file against the `sha256` in its manifest (`FILE.json`): `sha256sum FILE`. Do not
   leave this to the server: it accepts a file that has lost its last few bytes. (The role's
   `restore` hook checks it itself.)
3. Start the instance. A server that was never initialised takes no restore (it answers
   `Vault is sealed`). Initialise it with one share
   (`bao operator init -key-shares=1 -key-threshold=1`) and unseal it (`bao operator unseal`).
   This share and root token are throw-away ones: keep them nowhere.
4. With that root token (`read -rs BAO_TOKEN; export BAO_TOKEN`), run
   `bao operator raft snapshot restore -force FILE`.
5. The instance now seals itself, a moment after the command returns. Wait until `bao status`
   shows `Sealed true`. The throw-away share and token no longer work.
6. **Restart the server** (`systemctl restart openbao` on a host the role set up). Until then it
   keeps the throw-away's share numbers and refuses your shares. `bao status` must show your `N`
   as `Total Shares` and your `T` as `Threshold` before anyone enters a share.
7. Unseal with the shares that were current when the snapshot was taken (procedure 1). For a
   snapshot older than the last rekey that is the old set (procedure 3, step 7).
8. Read back a few secrets you know, with a login the snapshot holds or a root token from those
   shares (procedure 2). If they read, the restore worked.
9. When this is only an exercise: revoke any root token made during it, then destroy the
   instance.

## 5. The break-glass SSH key

The key logs in to the break-glass account only, never the deploy account. The account's sudo
needs a password held in the same custody.

1. Fetch the key and the password from custody at the console you use.
2. Log in: `ssh -i KEY breakglass@host.example.test`. Use only the one host you need.
3. Do the repair. Use sudo with the password for the steps that need it.
4. Log out. Return the key to custody and record the use.
5. Once a year, make a new key: create it, put it in custody, replace the one public key the
   hosts accept, check it logs in, and destroy the old one.

## 6. Off-site credentials

Off-site copies are encrypted before they leave the lab. To read one back you need the
encryption key and the provider's credential.

1. Fetch both from custody. Without the key, the copy is unreadable by design.
2. Log in to the provider and fetch the newest object for the guest or store you need.
3. Decrypt on a machine you trust. Check the digest the lab recorded for the object.
4. Restore as in the restore drill for that service; then return the credential and record the use.

## Encrypted copies of state that holds secrets

An application whose files hold passwords or keys is exported as one encrypted file, `<name>.tar.age`, with a
manifest (`.json`) beside it that says when, how big, how many files and for which key. It is encrypted to one
public key while it is read (role `compose_app`, job kind `sealed`); no clear copy is written. The private half is
made and kept by a person, on a machine no agent works on. Nothing in the lab can open these files, so nothing in
the lab can test them either: the person does, now and then.

1. Take the `.tar.age` files, their `.json` files and `tools/sealed_copy.py` to a machine you trust with python3
   and `age`.
2. `python3 sealed_copy.py check --key KEYFILE *.tar.age` decrypts to nowhere and compares with the manifest.
   Without `--key` it asks for the key. It prints no content.
3. To put one back: `python3 sealed_copy.py restore --key KEYFILE NAME.tar.age NEW-FOLDER` (with `--owners`, as
   root, owners and modes too). Stop the application, move its folder aside, move the restored files in, start it.
4. A secret store's copy is its storage folder as a power cut would have left it: start the same release on it,
   with the same node id and cluster address, and unseal it (procedure 1).

A lost private key means these copies are lost; the guests' image backups are not touched by that. For a new key,
change the public one: older copies still need the older key.

## F-13: how the exercise is recorded

F-13 asks that each procedure above was exercised at most 180 days ago. It is a manual
criterion of the invariants register: no command can decide it, because the exercise is a
person at a console. For each procedure the record holds a date, who did it, the procedure
number here, and the result. The newest date of each procedure must be 180 days old or less.
The overlay keeps the record; this repository holds the criterion only.

The exercise on the real lab includes a restored snapshot unsealed in the restore zone with
the real shares (procedure 4). That instance is destroyed afterwards.

Every night CI rehearses, on throw-away servers of the pinned release, with throw-away shares:
a root token from the shares (procedure 2, the role README's commands); new shares (procedure 3,
the commands above); and the snapshot-only principal's snapshot restored
into a rebuilt server, which then answers to the old shares only and holds the same data
(procedure 4, over the API the role's tasks use). It does not try your own host's snapshot, your
shares in your holders' hands, the role's run on a host or the `bao` commands of procedures 1
and 4, and it does not replace the exercise.

## Checking the dumps and the drills

Both commands read files only and contact nothing. They exit 0 when everything passes, 1 when
something does not, and 2 on a usage error or a file they cannot read. What they cannot judge
is never a pass.

```sh
hnx recovery dumps check --registry services.yml --manifests manifests/ [--json]
hnx recovery drills check --records drills.json --max-age 90d \
  --rto services.yml --exports services.yml
```

**Dumps.** Copy each export's `manifest.json` into a folder, one file per guest and application
(any name ending in `.json`). The command reads every `recovery` entry of the registry and finds
its dump only by what the entry declares:

```yaml
recovery:
  db: {engine: sql, method: pg-dump, schedule: 24h, retain: 14, rto: 4h, rpo: 24h,
       dump: {app: openproject, job: postgres, image: web}}
```

`app` and `job` are the names in the manifest. `image` is optional: the service that runs the
product, so that a manifest written with another version is noted. Each entry gets one word:

- `ok`: dumps written by the last run, younger than `rpo`.
- `too-old`: older than `rpo`, or the last run failed to take them again (the manifest does not
  say how old the copy it kept is).
- `missing`: the manifest has no such job, or what it lists is no dump (no file of the engine's
  kind, or no table recorded in any).
- `wrong-method`: for example a `mysql` job under `method: pg-dump`. A file copy (`tree`) fits
  every file-based method: the manifest does not say how it was made consistent.
- `not-judged`: no `dump` declared, no manifest handed in, two manifests for one application,
  two entries that cannot be told apart, or a manifest dated more than an hour ahead.

A manifest does not name its guest. `--manifests HOST=PATH` says which registry host the files at
`PATH` came from, and then only that host's rows read them. Rows on different hosts that name the
same `app` and `job` (a retiring one beside the primary) need it; without it one application's
manifest is judged as the guest the row is on, so hand in that one. Two entries on one host that
name the same job are never judged: they cannot be told apart. The same manifest handed in for
two hosts (the file, a link or a copy) proves neither, and an empty `PATH` is refused.

**Drills.** `--exports` (X-07) asks for a verified restore of each entry's application export.
`--rto` (F-14) compares the entry's `rto` with the time of that drill. The drill restores the
guest image and checks the export; it starts no service. A pass means the `rto` was not already
missed by the restore alone, not that the service was back in time. A row with a service drill
(below) is judged by that drill's time instead, which is the time to be back. Without `--rto` or
`--exports` the command judges the drilled guests (F-10); name the guests that must be there
with `--require`.

The drill records are kept by application name. Where rows on different hosts name the same
`app`, or two entries name the same job, `--rto` and `--exports` fail for them, and nothing turns
that green except giving each its own application name, or for `--rto` a service drill of the row.

**Service drills** (ADR-0042 decision 3) restore a dump into a throw-away instance and run the
capability's suite on it. Only the lab-in-a-box runs one so far (`smoke.sh --service-drill`); no
real host does. Its record is `services.<row>.service` in the drill records, judged as
`service:<row>`. The drill's target file comes from the row's conformance target:

A drill restores with the image digest the dump's manifest says wrote it. Given the current pins
that differ, it then restores again with those (`rto` and `duration` are of the first restore).
The first restore's record is saved before the second starts, with `current_pin: pending`
(`writing_verified`, not `last_verified`, when it passed). One left that way belongs to a drill
that is still running or did not finish: the status source and `drills check` do not show it as
passed (a warning, or what an earlier record already makes it).
Two outcomes are neither a plain pass nor a plain failure (`outcome` in the record):

- `not-proven`: the manifest records no digest (the export runner records one for database engine
  jobs only, so a file or SQLite job is always this). It is not counted as a pass or as a failed
  restore: the status source and `drills check` warn, and a row with no earlier pass stays failed
  as never verified.
- `image-gone`: an image the restore needs can no longer be pulled. The drill fails.

The lab-in-a-box dumps from the running stack, so its writing and current pins are one.

```sh
hnx recovery drills target --registry services.yml --site site.yml --row NAME --target FILE \
  --endpoint CAPABILITY=URL [--drill-port PORT] [--out FILE]
```

It is refused (exit 1), and nothing is written, when it names an address or name of the live lab,
a secret that is not in the drill's own store (the
`drill/` area), or anything it cannot judge. Loopback is accepted only on a `--drill-port`, a
port of the drill instance that neither the registry nor the lab's compose file publishes.

A row with a `recovery` block that was never drilled as a service is a warning in the status
source, and `--rto` prints it without failing for it: it has no drill that missed an `rto`. A
record dated in the future fails both.

**Scheduled.** The core module [`core-recovery`](../modules/core-recovery/README.md) runs these
daily as criteria: restores proven (F-10), recovery targets met (F-14), export hooks exercised
(X-07) and dumps current (the recovery half of X-02). Its role `core_recovery` installs them on the
backup host, opt-in. A file that is missing or cannot be read is exit 100 (could not measure), never
a pass.

## What this page does not say

It names no holder, place or host. Those go in the overlay.
