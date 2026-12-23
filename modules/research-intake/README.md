<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `research-intake`: the way in for files on a closed research machine

A feature module ([module manifest](../../docs/modules.md)). A listed sender hands one suspicious file, with its
origin, to a machine that has no way out. The file is stored unopened, read-only, under its SHA-256, on a disk
that runs nothing. Every request leaves one line in an index, which another machine reads.

| | |
|---|---|
| Kind | feature, no slot, no registry row, no public route |
| Host role | `server`: kind `vm`, exposure **isolated**, baseline `base`, footprint 1 vCPU, 512 MB, 1 GB (the files' disk is the site's) |
| Role | `research_intake` (role interface v1) |
| Runs | `hnx-research-intake.socket` (root opens the port) and `.service` (its own user, no network of its own) |

## What it holds to

- **No way back into the site.** The machine asks no secret store and writes to no database. The play puts the
  SHA-256 of each sender's key on it, never the key. The index is fetched, not sent.
- **A sender is a key and an address.** The key works only from the address listed for it and only between its two
  dates. The host name a sender writes into the form is a note and decides nothing.
- **A file is bytes.** It is written to disk while its hash is computed: not held in memory, opened, unpacked or
  run. The name the sender gives is text in `provenance.json`; no path is made from it.
- **All or nothing.** An upload that breaks off, a form that is wrong or a disk that fills leaves no file. A file
  whose index line cannot be written is not kept. An upload that a stop of the service cuts off (a new certificate
  restarts it) has no index line, only a count in the journal at the next start: send the file again.
- **Its own disk.** The play stops, the health hook fails and the service answers 503 when the folder is not on a
  mount of its own with `noexec`. The unit lays no `noexec` of its own over the folder, so all three see the disk.
  The service sees it as it was when the service started: after a remount on the host the health hook sees the change at
  once, the running service only after a restart.
- **Nothing starts by itself.** A file that arrives lies there. No part of this module opens, sorts or passes it on.

## The request

`POST https://<hostname>/sample`, `multipart/form-data` with exactly two parts, header `Authorization: Bearer <key>`:

| Part | Content |
|---|---|
| `file` | the file, as it is |
| `provenance` | JSON with exactly `source`, `operator_note`, `hostname`, `ts`; all text, none empty |

`ts` is the time the sender states, with its zone, from 2000 to 2099. It is a note like the other three: the machine
writes its own time beside it.

| Answer | Meaning |
|---|---|
| 201 | taken; `{"result": "taken", "sha256": ..., "size": ...}` |
| 208 | this file is already here (the first origin stays; this request has its own index line) |
| 400 | the form, the provenance or the length is wrong, or the upload broke off |
| 401 | no key, an unknown key, or one outside its dates (the answer names the date and this machine's clock) |
| 403 | the key is right, the address is not |
| 404 | another path |
| 413 | the file is larger than `research_intake_max_file_bytes` (2 GiB) |
| 429 | too many requests this hour; `Retry-After` says how long |
| 500 | nothing was stored; try again |
| 503 | the disk for samples is not ready |
| 507 | the disk is nearly full, or the space for samples is used up |

A refusal's body is `{"error": <fixed word>, "message": <one sentence>, "server_time": ...}`.

**A large file needs `Expect: 100-continue`.** With it a client hears a refusal before it sends the file. Without it the
service refuses while the file is still coming, waits 3 seconds and closes: the sender sees a broken connection instead
of the answer. The index has the reason either way.

## What lies where

`<incoming>/<sha256>/sample` (0400) and `provenance.json` (0440), both the service user's. To work on a file, copy it
as an administrator to the place you work in; the original stays as it came. A file named `KEEP`, or anything else
beside the two, keeps the folder from the retention.

The index is `/var/lib/hnx-modules/<id>/index/requests.jsonl`, rotated once at 5 MB. A line has `n` (a running
number), `time`, `result` (`taken`, `known`, `refused`), `status`, `reason`, `address`, `sender`, `sender_key` (the key's
id), `sha256`, `size`, and what the sender stated: `file_name`, `stated_hostname`, `stated_source`, `stated_note`,
`stated_time` (clipped at 300 characters). What is not known is `null`. A line never holds a key.

- A connection that is no request has a line too: `tls-failed`, `no-request`, or `too-slow`.
- Over the hourly limit there is one line a minute for each listed address (all others count as one), and `repeats` says
  for how many it stands. What is still held when the minute ends gets its line then.
- `line-after-a-stop`: the service was stopped between storing a file and writing its line. The next start writes the
  line for every such file. If the index cannot be written just then, the service starts all the same and a later start
  writes the line.

The one account that may read it (`research_intake_reader_pubkey_ref`, with `research_intake_reader_address`) has a
forced command that prints the index and nothing else.

## Settings

Required: `research_intake_logical_id`, `research_intake_listen_address`, `research_intake_hostname`, and

```yaml
research_intake_senders:
  - name: desk
    address: <the sender's one IPv4 address>
    bearers:
      - {id: "2026-01", ref: "secret:research-intake/sender-desk", valid_from: "2026-01-01T00:00:00Z", valid_until: "2026-07-01T00:00:00Z"}
```

**A new key**: add a second bearer with its own reference, run the install playbook, change the sender, and drop the
old entry later. Until its end date the old key works beside the new one. **To end a key at once**, remove its entry
and run the playbook. Limits, retention and the reader are in
[`defaults/main.yml`](roles/research_intake/defaults/main.yml).

## When the clock is wrong

A closed machine reads its hypervisor's clock, and the end date of a key hangs on it. A clock that is **ahead** ends
keys early (401, with the machine's time in the answer). One that is far **behind** makes keys "not yet valid" (401).
One that is a little behind lets an ended key live on for just as long as it lags. So the health hook compares the
guest's clock with the control host's and fails at more than 120 seconds. The retention deletes nothing while no key
is valid, so a clock that is years ahead cannot make every file "old".

## Retention

Once a day the service counts what is older than 90 days, without a `KEEP`, and writes that into the index.
`hnx-research-intake due --config /etc/hnx/<id>/intake.json` lists the folders. It deletes them only with
`research_intake_retention_delete: true`.

## Install, check, remove

`playbooks/install.yml` (a second run changes nothing; a check run also works before the first install), the role's
`health` hook, and `playbooks/remove.yml`, which closes the port and removes the units, settings, credentials and the
reader's key. The files and the index stay.

## Limits

- An address is not a person: everything on the sender's machine that can read the key can send.
- Eight connections are served at once. One has 15 seconds from its start to the end of its headers, however it sends
  them, so clients without a key hold the door for seconds. Somebody who may reach the port and never stops can still
  make a sender wait; the firewall decides who that is.
- The hourly count is in memory; a restart begins a new hour.
- Bytes on this disk are hostile. Nothing here says whether a file is malicious.
- Nothing is backed up or exported: a possible sample must not reach the backup store.
