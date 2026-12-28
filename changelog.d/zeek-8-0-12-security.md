---
group: Security
---
module `zeek`: the pinned base image moves from Zeek 8.0.8 to 8.0.12 (tag and multi-arch manifest digest together; `product.version` follows), past the 14-day cooldown. The four releases fix memory-safety, resource-exhaustion and evasion flaws in analyzers that parse whatever is on the wire, among them two critical use-after-frees in 8.0.12 (tunneled IP fragment reassembly, GHSA-qq2q-8rg5-gmxc; SMTP BDAT, GHSA-7jx4-r6g7-37xj). The log files and their fields are unchanged in a side-by-side read of one capture; `dns.log` now also summarizes CAA, HINFO, SVCB and HTTPS answers in `answers` and `TTLs`. The script packages keep their commit pins.
