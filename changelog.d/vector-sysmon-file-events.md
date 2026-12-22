---
group: Fixed
---
Module `vector`: Sysmon events 11, 15 and 23 (file created, stream created, file deleted) are `file_activity` rows, with the file path, the acting program and user, and the SHA256 when the event has one. They no longer make `process_activity` rows: no program started.
