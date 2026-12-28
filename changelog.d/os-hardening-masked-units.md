---
group: Fixed
---
Role `os_hardening`: the `services` item never matched a `.socket` unit and masked a unit before stopping it. It now stops sockets first, then services, masks them afterwards and clears the failed state of those masked units.
