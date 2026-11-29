---
group: Fixed
---
lab-in-a-box: the bind guard refuses a non-loopback `LAB_BIND` while a volume that keeps a credential (`hnx-lab_object-store-meta`, `hnx-lab_uptime-data`, `hnx-lab_postgres-data`) exists from an earlier run, and `lab_init` deletes every object-store key other than the configured one; `smoke.sh` no longer runs `.env` as bash after the guard (it exports the values the guard judged); the Uptime Kuma provisioning fails closed when an admin account exists that does not accept the configured password.
