---
group: Added
---
ansible/roles/chrony (control time-sync): sets the host's timezone, UTC by default (`chrony_timezone`), with `timedatectl` only when it differs, and restarts the running services that read the zone at start (`chrony_timezone_restart_services`, cron by default) while that restart is owed, so every guest and hypervisor on a baseline logs and schedules in one zone; `--check` reports the change through the restart-owed marker.
