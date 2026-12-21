<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `audit-trail`: the AI agents' audit trail

A feature module ([module manifest](../../docs/modules.md), draft). It replaces the old lab's agentmetry
app: senders post one audit event per agent tool call, this service tags it with a MITRE ATT&CK tactic
and technique and stages it for the lake's `soc.agent_audit` table, which [`lake-writer`](../lake-writer/README.md)
commits. The tagging is for the lab's own self-audit of what its agents do.

| | |
|---|---|
| Needs | `cap:object-store`, `cap:secrets`; the `lake-writer` module commits what is staged |
| Host role | `server`: kind `vm`, baseline `base`, 1 vCPU, 512 MB. Place it where the senders (through the edge) and the object store answer |
| Role | `audit_trail`: one script and one systemd service, run by the runtime release's interpreter |
| Host precondition | the homelab-next runtime release (`hnx_runtime`), first (readiness checks it can import the package and the S3 client) |
| Config secrets | the ingest key and the object store key pair (names in `module.yml`) |
| Registry rows | none declared: the site declares the endpoint's row in its own registry (`public_hostname`, `auth: own`) |

## The endpoint

`POST /api/v1/audit/ingest` on `audit_trail_listen_address:audit_trail_port`, header `X-API-Key`, body one
event (a JSON object, at most 1 MiB): a canonical event (`schema_version` 1), or the flat payload an agentmetry
adapter posts (`source_app`, `event_type`, `tool` ...), which is made canonical first. The path and header are
agentmetry's too, so a sender changes only its URL and key. A flat payload has no id, so one sent twice is two rows.
Not carried over: approvals inferred from the event stream, and agentmetry's own detections. `GET /healthz` answers `{"status":"ok"}` with no credential.

| Answer | Meaning |
|---|---|
| 202 | `{"status":"accepted","uid":...}`: the row is on disk (fsynced) |
| 400 | not a JSON object, empty or over 1 MiB |
| 401 | missing or wrong key (constant-time compare; checked before the body is read) |
| 503 | the spool could not keep the event: retry |

## ATT&CK tags and the row

`homelabnext/agent_audit/attack.py` maps the tool's method (`tool.qualified`, spellings folded) to a tactic and
technique, and upgrades on the command or arguments: a key or credentials file is Credential Access
(T1552.004 / T1552.001), a shell that reaches a non-loopback host is Command and Control (T1071.001); a
`tool.mitre` the sender already set is kept. The mapping is adapted from agentmetry (Apache-2.0, see `NOTICE`).
`rows.py` flattens one event to the table's columns: `time`, `uid` (the `event_id`, else the SHA-256 of the
canonical JSON), `tlp`, session, source app, host, actor, action, tool, MCP server, model, the four ATT&CK
columns, the policy rule, action and `policy_blocked`, and `raw_data` (the event, cut at 256 KiB).
Credentials found in any text of the event are replaced by `[REDACTED:<type>:<n>]` before the row touches the
spool, whatever the sender masked: the platform screener's secret types, literals put in variables, what
follows a half-masked header, long random runs and capability URLs; a value found once is replaced wherever
the event repeats it. It is a pattern search: a bare value with nothing that marks it can pass.

## Staging

The spool, the batch files and the upload are `homelabnext/lake_staging.py`, and the service plumbing (settings, key and size checks, flusher, start and stop) `homelabnext/lake_receiver.py`; the [`vulnerability-intake`](../vulnerability-intake/README.md) receiver uses the same two.

Rows are appended to `spool/current.ndjson`. Every `audit_trail_flush_s` seconds (30), or when
`audit_trail_flush_rows` (500) wait, the spool is closed into a batch file and uploaded, oldest first, as one gzip
NDJSON object at `<bucket>/<prefix>agent_audit/dt=YYYY-MM-DD/hour=HH/<id>.ndjson.gz` (the lake writer's
`STAGING_LAYOUT`), each line carrying `labels.hnx_tlp` (`audit_trail_tlp`, default `amber`). The `<id>` is fixed
when the batch file is made: a failed upload keeps the file and retries the same key with the same bytes, and no
key is given to different content. A spool left by a crash is staged at the next start. Nothing is dropped; a resent
event is one row (the lake writer's `uid` key).

## What the overlay adds

- the guest and the `server` placement; the group variables `audit_trail_logical_id`, `audit_trail_listen_address`,
  `audit_trail_s3_region` and `audit_trail_object_store_id` (or `_url`); the lake-writer instance lists `agent_audit` in its tables;
- the listener is loopback behind the edge (as `alert-intake`): `validate` refuses a plain LAN address; the edge
  serves the TLS and forwards to it;
- firewall rules: the endpoint from the edge only, the object store out;
- the three secrets in the secret store; the senders get the ingest key.

## Install, health, backup

`ansible-playbook -i <inventory with --selection> modules/audit-trail/playbooks/install.yml`, or the apply path.
`health` proves the files, the unit, `/healthz`, a 401 for a caller with no key and the spool's form; it does not call
the object store. `export` copies the spool's files under `export/<stamp>/`; `restore` adds them to the live spool.

## Backfill

**Deprecated (2026-12-19).** The backfill tool reads the audit database of one older lab only and that move is finished; it stays for a lab that still holds such an archive and may be removed in a later release.

`tools/migrate/agent_audit_backfill.py` brings an archived agentmetry audit database (SQLite, `audit_events` with the
canonical `event_json`) into the same table. `plan --db` counts the archive read-only (rows, oldest and newest event,
rows per source app and per UTC day). `stage --db --out DIR` reads it in id order, streaming, and writes the receiver's
gzip NDJSON objects under `DIR/agent_audit/dt=.../hour=.../backfill-<first id>-<last id>.ndjson.gz`: one object per UTC
hour and at most `--batch-rows` (20000) rows, each line the receiver's row plus `labels.hnx_tlp` (`--tlp`, default
`amber`). The names and the gzip bytes depend only on the data, so a rerun makes the same objects and the lake writer's
`uid` key makes a replay add nothing; `_checkpoint.json` lets a stopped run resume, and a row whose `event_json` is not a
JSON object goes to `_rejected.ndjson` with its id and the reason. A row with no readable time takes the time of the row
before it. `upload --out DIR --bucket B [--prefix P]` puts the objects into the staging bucket through the receiver's
object-store adapter and credential variable names (`HNX_AA_S3_*`), skipping any key already there and deleting nothing;
the `lake-writer` then commits them like any other staged batch.
