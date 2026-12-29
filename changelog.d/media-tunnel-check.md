---
group: Added
---
The media-automation module looks every hour (`tunnel-check` timer, and in the `recover` hook) whether the VPN container rebuilt its tunnel interface without restarting, and restarts only the torrent client's container then. Switch: `media_automation_helper_tunnel_check_enabled` (on with the daily ban reset).
