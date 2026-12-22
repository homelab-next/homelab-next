---
group: Security
---
Modules `misp` and `freshrss` can run the lab's own image (`image/Dockerfile`): the pinned upstream application image with only PHP upgraded, for CVE-2026-109618. Pinned as `<version>-php<php version>@sha256:<digest>` and loaded from an archive whose sha256 is checked. Both roles now refuse to replace the application's container by an image with an older PHP, which includes a converge on the upstream pin where PHP was upgraded inside the container. A stopped or restarting container, whose PHP cannot be read, is replaced only by the lab's own image (`*_allow_older_php=true` overrides both).
