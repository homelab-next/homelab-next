---
group: Added
---
guests (schema 1.13): `lifecycle.protection` sets the hypervisor's removal protection of a VM or container; the Proxmox VE render writes `protection = true|false`, so a plan no longer differs on a guest that has the flag. The output of every guest without the key is unchanged. While the flag is set, deleting takes two steps (docs/compute-model.md, "Removal protection").
