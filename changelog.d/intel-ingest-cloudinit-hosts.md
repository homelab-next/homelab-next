---
group: Fixed
---
intel-ingest: the hosts block is also written into the cloud-init hosts template (`intel_ingest_cloudinit_hosts_template`, default `/etc/cloud/templates/hosts.debian.tmpl`, only if the file exists) under a distinct marker, so a boot's `manage_etc_hosts: true` regeneration no longer wipes the block from `/etc/hosts`.
