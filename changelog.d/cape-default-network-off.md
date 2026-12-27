---
group: Security
---
modules/cape: libvirt's own `default` network, which is routed out with NAT and used by nothing here, is taken down and out of the boot, and the health hook fails while it is up. A site that uses it sets `cape_default_network_off: false`.
