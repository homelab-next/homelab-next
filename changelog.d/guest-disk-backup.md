---
group: Added
---
guests (schema 1.12): a VM's disk may say `backup: false`, and the Proxmox VE render leaves that disk out of the hypervisor's backup (`backup = false` on the disk). The default is true and the output of every guest without the key is unchanged.
