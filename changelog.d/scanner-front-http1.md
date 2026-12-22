---
group: Security
---
The vulnerability scanner's TLS front speaks HTTP/1.1 only. Its pinned nginx is older than the fixes of CVE-2026-123007 and CVE-2026-123633, which both need HTTP/2, and the unprivileged image has no release with them yet.
