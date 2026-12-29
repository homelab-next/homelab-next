---
group: Added
---
media: a timer removes converted films from the transcode tmpfs once nothing has read them for `media_transcode_leftover_minutes` (default 60; 5 when less than a quarter is free; 0 turns it off), so an app that was cut off cannot leave the folder full. The media server is not restarted.
