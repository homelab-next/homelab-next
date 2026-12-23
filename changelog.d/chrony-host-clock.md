---
group: Added
---
ansible/roles/chrony (control time-sync): `chrony_host_clock` (off by default) lets a KVM guest that reaches no time server read its host's clock through the module `ptp_kvm` as a PHC reference clock; `chrony_server_ids` and `chrony_pools` may then both be empty. The guest trusts its host's clock, so the host has to be synchronised itself.
