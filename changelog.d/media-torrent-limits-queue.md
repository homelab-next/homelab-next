---
group: Added
---
The media-automation module can keep the torrent client's speed and queue settings (`media_automation_qbittorrent_settings`; unset keys are not touched). The stalled-repair helper now covers Lidarr too and removes a completed, never-imported download only when the disk proves why (a sample-only or junk-only folder: blocklisted; a folder that does not exist: not blocklisted), with a per-run limit and a dry-run switch. Fixed: the stall pass no longer deletes a stopped or finished torrent (qBittorrent 5 names its paused states "stopped").
