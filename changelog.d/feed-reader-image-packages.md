---
group: Security
---
The feed reader's own image now upgrades every installed Debian package, not PHP and Brotli alone, and stops when the web server is older than the fixes for CVE-2026-119618 and CVE-2026-137827. The application's version is unchanged; rebuild the image and pin the new digest.
