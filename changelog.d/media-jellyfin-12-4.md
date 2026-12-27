---
group: Changed
---
`media` pins Jellyfin 12.4 (was 12.1). 12.2 migrates the database at its first start and Jellyfin does not support going back (the way back is the old pin plus a copy made before), so the role now takes a checked copy of the config, with the server stopped, into `export/before-<new>-from-<old>/` before a newer image first starts (also on a plain `install`), and refuses a pin older than the version that runs.
