---
group: Changed
---
- `wazuh`: manager, indexer and dashboard images 4.14.11 to 4.14.12 (released 2026-12-21; `product.version` follows). The indexer's OpenSearch moves from 2.19.7 to 2.19.8, so take an export before the upgrade: OpenSearch does not start on data written by a newer version. The stock ruleset gains rules for CVE-2026-142748 (IIS and ASP.NET).
- `wazuh_agent`: the agent package 4.14.11 to 4.14.12. Upgrade the `wazuh` module first: an agent must not be newer than its manager.
