---
summary: 'Module manifest reference: hnx modules remove, its steps, its record file, approvals and when a removal counts as finished.'
summary_of: outline:sha256:f35050d41a7f14a4
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Modules: removing one

> Part of [the module manifest](../modules.md) ([[modules]])
> ([ADR-0040](../adr/0040-modules-are-replaceable-by-construction.md), decision 3).

`hnx modules remove ID` removes a module the site no longer selects. It deletes nothing itself.

```
hnx modules remove ID --base REV --site site.yml --services services.yml   # the plan
hnx modules remove ID --base REV --overlay DIR --run --record removal.json \
    --inventory hosts.yml --running census.json
```

`--base` is a commit that still selects the module (`--ci-base` picks it as CI does). The site and
its registry in the tree no longer name it; the module's directory is still there. The inventory
still holds the module's groups.

## Steps

Without `--run` the command prints the plan and changes nothing. It refuses while the site selects
the module, or while a selected module requires a slot that only this one served.

1. **Export.** It runs the export hook of each dataset's role, then stops until every dataset has a
   copy: `--export DATASET=PATH` (a file or directory readable here). The record keeps each path,
   size and sha256, and checks them again before the remove playbook runs: a copy that is gone or
   changed stops the removal, and only a new record takes a new copy. A manifest with `export_first: false` says why instead (`discard_reason`).
   A copy is taken only from a place that may hold it: see [Where an export may be kept](tlp.md#where-an-export-may-be-kept).
   With no such place listed, no export hook runs. A destination listed after the removal began is
   read with `--destinations-base REV`, a commit that follows `--base`; the record stays.
2. **Remove playbook** (`lifecycle.remove`), through `ansible-playbook`. A play with no host in
   the inventory stops the removal, because Ansible would report success for it. A failed or missing
   `ansible-playbook` shows its exit code and last output lines.
3. **Lists.** One `<record>.reconcile.<kind>.json` per kind, for the provider's own apply. A name
   is on it only if the census has it with the module's label, the base render produced it, the
   render without the module does not, and the manifest does not keep it. A DNS record is matched
   by the label its row answered by (a primary row by its capability), and not while any row of
   the registry answers by it.
4. **Tombstones** in the record: SSO client ids, secret paths, DNS names, and identifiers marked
   `tombstone`. They are recorded; nothing yet refuses a later module that takes one.
5. **Approvals** for SSO clients, secrets and lake tables. Their lists stay empty and a
   `<record>.proposal.<kind>.json` is written: the params of a broker request for the action
   `module.reconcile`. Pass `--approval FILE` (a JSON object `{request, approval}` as the broker
   holds them) with `--broker-manifest FILE`, the site's, which must hold the action behind an
   approval. The broker's own decision code judges the receipt: the approver, the times and the
   digest of the list. A released list carries `expires`; after it the list is emptied and waits
   again, and a provider's apply must not use an expired list. A receipt for a kind with no
   waiting list is skipped. The file itself is not signed, so it is only as trustworthy as
   whoever can write it.
6. **Proof.** The [decommission audit](../decommission.md) of the module.

## The record

The record file is written before and after each step, so a removal that was interrupted goes on
when the same command is run again. It belongs to one module and one base commit.

## Finished

Exit 0 means the audit found no remnant, left nothing to `REVIEW`, proved every kind the manifest
declares, and had a census. Otherwise the record stays open, the kinds are named and the exit is 1; run again with a
newer census. `REVIEW` volumes do not block: data left on a host is the operator's. A row name that
a successor's instance keeps is left out of the proof, and the output names it. Firewall rules and secrets have no reader yet, and no
role runs the SSO and DNS readers, so the removal of a module that declares those stays open.
