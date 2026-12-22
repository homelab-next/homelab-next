---
group: Security
---
The research service can run an own image with a fixed Brotli (CVE-2026-111497). `modules/research/image/Dockerfile` builds the pinned upstream image with only Brotli upgraded: the Python package to 1.2.1 and Debian's `libbrotli1`. To use it, build it, save it and pin it with `research_image`, `research_image_archive` and `research_image_archive_sha256`. Nothing changes for a site that does not.
