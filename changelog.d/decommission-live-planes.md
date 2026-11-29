---
group: Added
---
`hnx decommission snapshot`: a read-only exporter (hypervisor guests, firewall files, volumes, backup jobs, HA, PCI/USB mappings, cloud-init snippets, SIEM roster, DNS records, EDR clients) that writes the snapshot `hnx decommission check` reads, and three new planes (`hv-mapping`, `hv-snippets`, `edr-roster`); `dns` now reads structured records and `hv-volumes` flags a renamed volume carrying the guest name, so a retirement is proven by the tool instead of by hand.
