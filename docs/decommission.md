---
summary: 'The read-only decommission audit: hnx decommission check, its statuses, the planes, adapters and fakes, the snapshot exporter, and a positive control.'
summary_of: outline:sha256:6f4d4340918adf68
---
# Decommission audit

Building a guest has a path; tearing one down needs one too, or each remnant (a dead firewall
file, a playbook still targeting the host, a monitoring target, a secret name, a DHCP lease)
lives until somebody trips on it. `hnx decommission` is the read-only audit that answers
"what of this retired guest is still lying around?" across every plane.

```
hnx decommission check old-core --vmid 170 --ip 192.0.2.99 --root . --snapshot state.json
hnx decommission plan  old-core --vmid 170 --root . --snapshot state.json   # ordered teardown list
hnx decommission planes                                                    # list the planes
```

Exit codes: `0` clean, `1` remnants, `2` usage error, `100` nothing could be measured.
`--strict` also fails on REVIEW and SKIP. `--json` is machine readable.

## Statuses

| Status | Meaning |
|---|---|
| `CLEAN` | measured; nothing left |
| `REMNANT` | measured; something is still there (fails the audit) |
| `INFO` | worth knowing, not a failure (for example the vmid is now another live resource's) |
| `REVIEW` | a human decides (a code comment or narrative doc still mentions the guest) |
| `SKIP` | could not be measured. **Never counted as clean**; a run where nothing could be measured is `UNMEASURED` and exits 100 (could not measure, as everywhere in the repository), not 1 |

## Planes

A plane is a function `(Target, Adapters) -> Result` registered with `@plane("name")` in
`homelabnext/decommission/planes.py`. Add a plane by registering one; nothing else changes.

| Plane | Looks at | Source |
|---|---|---|
| `inventory` | inventory files and `host_vars/<name>` | source tree |
| `playbooks` | plays targeting the host, `import_playbook` chain, broken imports | source tree |
| `iac` | IaC definitions by name; a vmid now owned by another resource is `INFO`, so never delete by id alone | source tree |
| `live-refs` | any other mention; live config is a remnant, comments and narrative docs are `REVIEW` | source tree |
| `hv-config`, `hv-firewall`, `hv-volumes`, `hv-backup`, `hv-ha` | guest config, per-guest firewall file, disks, backups and volumes, backup-job (listed vmids, or an `all` job not excluding it) and HA membership. `hv-volumes` also flags a volume whose **name** carries the guest name (a renamed keep-for-a-week disk such as `retired-<name>-disk0` is still a remnant until destroyed) | hypervisor adapter |
| `hv-mapping` | PCI/USB resource mappings: REMNANT when the target was the only user or the description/id names it; a mapping no VM uses is `INFO` ("orphaned mapping"), never a failure alone | hypervisor adapter |
| `hv-snippets` | cloud-init snippet files whose name carries the guest name (`<name>-user-data.yaml`; a numbered sibling or a longer known guest's file is not a hit, the latter is `AMBIGUOUS`) | hypervisor adapter |
| `edr-roster` | endpoint-agent (EDR) server clients whose hostname is the guest | `edr` section |
| `siem-roster`, `monitoring` | telemetry agent roster, scrape/probe targets | adapters |
| `secret-names` | secret-store variable **names** only; values are never requested | adapter |
| `dns`, `proxy`, `dhcp` | records and aliases, edge routes, reservations. `dns` also reads structured records (`{zone,name,type,rdata}`): A/AAAA/CNAME whose name or rdata matches the name, an IP or an alias | adapters |

Word-bounded matching: `app-core` does not match `app-core-2` or `x.app-core`. `secret-names`
compares names with `-` and `.` folded to `_`: `app-core` (or an `--alias`) matches `app_core`
and `app_core_db_password`, never `myapp_core_token` or a numbered sibling's
`app_core_2_db_password`, because its action is to delete the entries. The prefix is still ambiguous (the key `app` also
matches `app_core_password`), so a hit that also matches another known guest (the snapshot's
`guests` list, or a `host_vars/<guest>` file in the tree) is reported `AMBIGUOUS` for review and
never as a name to delete. A path already
reported by `inventory`, `playbooks` or `iac` is not repeated by `live-refs`.

## Adapters and fakes

Probes never call `subprocess` or open sockets. They read through `Adapters`
(`homelabnext/decommission/adapters.py`): a source `Tree` (`DirTree`, `MemTree`) and snapshot-backed
sections for the hypervisor and the rosters. A snapshot is a JSON file your own exporter writes:

```json
{"hypervisor": {"guest_configs": {"180": "..."}, "firewall_files": ["180.fw"], "volumes": ["pool:vm-180-disk-0"],
                "backup_jobs": [{"id": "daily", "vmids": [180]}], "ha": ["vm:180"]},
 "siem": {"agents": [{"name": "app-core"}]}, "monitoring": {"targets": ["app-core:9100"]},
 "secrets": {"names": ["app_core_db_password"]}, "dns": {"records": []},
 "proxy": {"routes": []}, "dhcp": {"reservations": []},
 "dns_note": "a section may be {\"unreachable\": \"why\"} to model an outage"}
```

A missing section means "no adapter configured", a section of `{"unreachable": "..."}` means the
source could not be reached, and a section without the key its plane reads (a mistyped
`"record"` for `"records"`) was not measured; all three give `SKIP`, never `CLEAN`. Several
`--root` trees are read side by side, each path prefixed with its root's name, so two trees'
`playbooks/site.yml` are both scanned. A live adapter implements the same few methods.

## The snapshot exporter

```
hnx decommission snapshot --pve-host ansible@192.0.2.10 \
    [--siem ansible@192.0.2.20 --siem-container wazuh-manager] \
    [--dns-api http://192.0.2.53:5380 [--dns-user admin] --dns-password-env DNS_PW] \
    [--edr ansible@192.0.2.30 --edr-container edr-server --edr-binary edrd \
       --edr-api-config /config/api.yaml] --out state.json
```

The exporter is the one part of the audit that may use `ssh` (a subprocess) and one HTTPS call;
the planes still never do. It is read-only by construction: every remote command must match a
fixed allowlist (`READ_ONLY` in `homelabnext/decommission/export.py`) or it is refused unsent,
and the DNS password is read from the named environment variable (never argv, never written to
the snapshot; the API session is logged out afterwards).

| Section | Collected with |
|---|---|
| `hypervisor.guest_configs`, `guests` | `qm list` + `qm config N`, `pct list` + `pct config N` |
| `hypervisor.firewall_files` | `ls /etc/pve/firewall` (`*.fw` names) |
| `hypervisor.volumes` | `zfs list -H -o name`, plus `pvesm list` for every active storage |
| `hypervisor.backup_jobs` | `/etc/pve/jobs.cfg` (`vmid` lists, `all`/`exclude`) |
| `hypervisor.ha` | `ha-manager config` |
| `hypervisor.mappings` | `/etc/pve/mapping/{pci,usb}.cfg` ids, descriptions, and the VMs whose config says `mapping=<id>` |
| `hypervisor.snippets` | `ls /var/lib/vz/snippets` |
| `siem.agents` | `docker exec <container> agent_control -l` (id, name, ip, status); an empty roster is unmeasured |
| `dns.records` | Technitium `zones/list` then `zones/records/get?listZone=true` for each zone |
| `edr.clients` | `<edr cli> --api_config ... query "SELECT client_id, os_info.hostname ... FROM clients()"` |

Anything that could not be collected is recorded as unmeasured, so its plane is `SKIP`: one
failed hypervisor key goes under `hypervisor.unmeasured` (`{key: why}`) and the rest stay usable;
a whole section is `{"unreachable": why}`. The EDR server without an API client config is
unmeasured: the server-config `query` against a live datastore returned an empty answer on
2026-11-29, and an empty answer must never read as clean.

## A removed module (`--module`)

Modules leave objects outside their own directory, and `--module` is the audit for those (the
`contributions` plane, ADR-0040 decision 3). It is read-only and uses files only:

```
hnx decommission check --module ntfy --base main --running inventory.json \
    [--services services.yml] [--snapshot state.json] [--site site.yml --control OTHER_ID] [--examples | --overlay DIR]
```

- The module's names and identifiers come from its manifest **at the base commit**, so it may
  already be gone from the tree and the selection. A base that does not hold it is an error (exit
  2). The base is a commit of this repository (or `--root`), or of the overlay with `--overlay`.
  `--ci-base` picks it as CI does.
- `--running` is the census (`platform/module_inventory`, from `hnx modules gather`). From
  `--snapshot` only secret names are read.
- `--services` is the site's registry (the overlay's `lab/services.yml` by default with
  `--overlay`). It, not a host, says which service rows exist.
- Statuses and exit codes are those above. Each kind has one result and says how many it looked
  at. `CLEAN` is said only when everything the manifest declares of a kind was looked at: a kind
  nobody gathered, in whole or in part, is `SKIP` with the reason.
- In part, for example: a declared path outside what the census lists (it lists the folders in
  the data root, and below them only mounts, binds and volumes), and a `timer:<role>/<name>`
  job with no `unit`, so the manifest does not name its timer (`<name>` or `<role>-<name>` running is a
  remnant). Template units (`hnx-<name>@`) are not in the census at all.
- When the base manifest says the module makes objects of a skipped kind, the line says so and
  the kind is listed after the results as `not proven` (`not_proven` in `--json`). A service row
  makes an SSO client, a DNS record and firewall rules; a host role, firewall rules; a
  credential, a secret. Dashboards and alert rules are never declared.
- With `--module`, `--strict` fails on `REMNANT`, `REVIEW` and a kind not proven, not on other
  skips. Without it, a kind not proven does not change the exit code.
- `--control ID` audits a module the site selects, in the same files. If nothing of it shows, the
  audit cannot be trusted (exit 1); if nothing could be looked at, exit 100.

| Kind | It is the module's when | Read today |
|---|---|---|
| `units`, `agents`, `mcp_servers`, `tables`, `rows` | its name is bound to the id, or the base manifest declares it (a provider's declared row name that still answers is `REVIEW`: a successor may run under it) | the census; `rows` the site's registry |
| `sso_clients`, `dns_records`, `firewall_rules` | its label is the id | the census, where its reader is set up ([what it gathers](modules/census.md)); rules only from the hosts set to list them (`REVIEW` when not all were); an object with no owner label makes a kind `REVIEW` |
| `secrets` | its label is the id, or it is under `secret:<id>/` | the census, where its reader is set up; a snapshot name under `secret:<id>/` counts, but a snapshot alone never makes the kind `CLEAN` |
| `volumes` | it lies in the module's data root, is in its compose project, or has a name the manifest declares | the census; always `REVIEW`, never `REMNANT` |
| `notify_pairs` | the pair is bound to the id | the census, when a host holds a pairs record |
| `dashboards`, `alert_rules` | (no carrier yet) | no reader: always `SKIP` |

- An object that only has the id in its name, with no label, is `REVIEW` ("name only"), not a
  remnant.
- What an identifier with `on_remove: keep` covers is listed as kept, with that reason:
  `secret-name` the `secret:<name>/` namespace, `dns-name` that record, `lake-namespace` its
  tables, `service-name` that unit or row.
- A remove playbook keeps the module's data for the operator, and data is not a labelled object,
  so volumes left behind are `REVIEW`: listed for the operator (`--strict` fails on them).

## Positive control

A clean answer on a live guest means the audit is broken. `--control LIVE_NAME` runs the same
planes for a guest you know is live and exits 1 if it comes back clean. The test-suite does the
same end to end: `tests/decommission/` wires a fictional live guest into every plane (all flagged)
and a retired guest that is clean on every measured plane.

## Relation to `tools/decommission_check.py`

That tool is the service-swap scanner (step 8 of the swap procedure: does anything still point at
the retired *product*). It still gates `hnx swap`. Use this audit when a whole guest is retired.
Both match names with one function (`homelabnext.swap.decommission.word_pattern`), so a name
is a hit for both or for neither. They differ, deliberately, in what a hit means: the swap gate
counts a documentation mention as a finding (the swap is not done until every reference is
touched or allow-listed), while this audit marks a narrative mention `REVIEW`.
