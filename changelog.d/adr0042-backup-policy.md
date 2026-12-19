---
group: Added
---
Every guest and host says its backup policy out loud (ADR-0042 decision 1, checklist F-25): guest schema 1.11 adds `backup.reason`; `hnx guests validate` refuses a guest with no `backup` block or a `policy: none` without a reason (a retired guest is exempt, a planned one is not) and a hypervisor's `none` while a registry row with a `backup_job` sits on it; the `backup-jobs` target now also lists the reasoned opt-outs. The example labs and test fleets carry a policy or a reasoned `none` on every guest.
