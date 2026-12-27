---
group: Added
---
`modules/suricata` and `modules/zeek` (both 0.2.0) contribute health criteria, run on the sensor host: a stopped capture, packet drops above a share over a window, and for the signature sensor old rules and rules the engine could not load. Each role creates the criteria's account (`hnx-suricata`, `hnx-zeek`) and writes `/etc/hnx-modules/<module>/criteria.json`; add the account to `criteria_runner_users`. The network monitor's log directories now take the group `hnx-zeek` (mode `2750`), so that account reads the capture logs.

Each capture unit now keeps a `starts` file in its state directory under `/var/lib/hnx-zeek`, so the upgrade rewrites the units and restarts the captures.

**Action needed:** the role `suricata_enroll` moved to `modules/suricata/roles/suricata_enroll`. A playbook that names it, the rendered baseline playbook's `network-sensor` play included, needs that folder on its roles path (this repository's `ansible/ansible.cfg` and the overlay template have it; an existing overlay adds it): in `ansible.cfg`, `roles_path = <checkout>/ansible/roles:<checkout>/modules/suricata/roles` (or the same in `ANSIBLE_ROLES_PATH`). Its variables and hooks are unchanged.
