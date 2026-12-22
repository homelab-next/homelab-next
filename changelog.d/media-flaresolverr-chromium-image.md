---
group: Security
---
Module `media-automation` can run the lab's own FlareSolverr image (`image/Dockerfile`): the pinned upstream image with only Chromium upgraded, for CVE-2026-87491 and CVE-2026-125350. Pinned as `<version>-chromium<chromium version>@sha256:<digest>` and loaded from an archive whose sha256 is checked. Optional: with the upstream pin nothing changes.
