---
group: Fixed
---
Roles create the shared node exporter textfile folder only when it is missing and no longer change the mode or owner of an existing one, which had reset the ACL mask and taken the write right from other users of the folder. Role lint rule RL016 keeps it that way.
