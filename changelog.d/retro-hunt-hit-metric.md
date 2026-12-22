---
group: Added
---
The retro hunt can make a hit heard: with `retro_hunt_textfile_dir` set, the run writes `hnx_retro_sightings_last_run` and `hnx_retro_last_success_timestamp_seconds` for the host exporter (at once after a batch with sightings, so a later failure does not lose the number), and the new `RetroHuntSighting` rule of the metrics service fires as a warning. Who hears it is the site's choice. Without the setting nothing changes.
