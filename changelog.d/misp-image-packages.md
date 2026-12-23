---
group: Security
---
MISP's own image now upgrades every installed Debian package, not PHP alone, and stops when the web server is older than the fix for CVE-2026-123007. MISP's version is unchanged; rebuild the image and pin the new digest.
