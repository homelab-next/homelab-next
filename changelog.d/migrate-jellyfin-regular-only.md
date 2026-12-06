---
group: Fixed
---
`tools/migrate/jellyfin.py` skips (and reports) FIFOs, devices and sockets in the source tree instead of opening them, and opens every copied file `O_NOFOLLOW|O_NONBLOCK` with a regular-file check on the descriptor (audit finding B-F6).
