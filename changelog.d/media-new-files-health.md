---
group: Added
---
Media role: `media_health_new_files_hours` (`0`, off, by default) installs an hourly check for video files that have been in the library for that many hours but are not in Jellyfin's database, writes `hnx_media_new_files_*` textfile metrics, and makes `health` fail on them; counts and ages only, never a title.
