---
group: Added
---
The media-automation module restarts the torrent client's container once a day (`qbittorrent-ban-reset` timer, 12:00 UTC) so its in-memory banned-peers list is cleared; it never touches the VPN container and skips the restart unless that container is healthy. Switch: `media_automation_helper_ban_reset_enabled`.
