---
group: Added
---
`hnx guests render --target terraform-proxmox --selection modules.yml --modules DIR` gives each guest with a registry row a start order and delay from the tiers of `hnx recovery order` (ADR-0042 step 8), so a hypervisor starts its guests in that order and stops them in reverse; `MANUAL.md` carries the command for a manual guest and for one that ignores `startup` (which gets no `startup` block). Without the two flags no order is rendered. With them, a missing registry, a cycle or an impossible placement renders nothing and exits 1. Applying a VM's order needs `Sys.Modify` on `/` in Proxmox VE, which the documented Terraform identity does not have. A test compares lab-in-a-box's `depends_on` with the graph.
