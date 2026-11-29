---
group: Fixed
---
The restore drill opens guest-controlled files in a mounted backup image with `O_NOFOLLOW|O_NONBLOCK` and a regular-file check (so a FIFO, device or link can no longer hang or redirect it), walks for exports without following directory links, caps manifest/listing size, mounts the image `nodev,nosuid,noexec`, and turns SIGTERM into a clean exit so teardown runs (audit finding F19, CWE-400).
