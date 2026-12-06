---
group: Fixed
---
constraints: filelock 4.2.4 -> 4.3.1 (via cachecontrol, pip-audit's own dependency). `pip-audit` reported 30 advisories against 4.2.4 (CVE-2026-144333 through CVE-2026-144405; fixed in 4.3.0, one already in 4.2.12) and failed its required check on every open pull request. The 14-day cooldown is waived for it under the advisory exception (CONTRIBUTING, "Security releases waiting out the cooldown"): `CONSTRAINTS_FRESH` carries `filelock=2026-11-23`, which lapses on its own once the cutoff passes that date (tests/packaging/test_constraints_cooldown.py then asks for it to be dropped). Hashes are uv's from PyPI's file listing.
