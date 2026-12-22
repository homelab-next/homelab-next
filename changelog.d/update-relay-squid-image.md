---
group: Changed
---
**Update relay: newer Squid image build.** `modules/update-relay` pins the 2026-12-21 rebuild of
`docker.io/ubuntu/squid:7.2-26.04_stable` (same `squid 7.7-0ubuntu0.26.04.2`; newer Ubuntu `perl`
and `libtdb1`). A test now holds what keeps the relay away from Squid's usual flaw areas: no ICP,
HTCP, peer, helper or ICAP setting, and `ftp://` refused before any allow line. No configuration
change.
