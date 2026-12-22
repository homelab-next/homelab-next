---
group: Security
---
The enrichment service can run an own application image with a fixed Brotli (CVE-2026-111497). `modules/intelowl/image/Dockerfile` builds the pinned upstream image with only Brotli upgraded: the Python package to 1.2.1 and Debian's `libbrotli1` and `libbrotli-dev`. To use it, build it, save it and pin it with `intelowl_image`, `intelowl_image_archive` and `intelowl_image_archive_sha256`. Nothing changes for a site that does not.
