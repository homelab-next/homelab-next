---
group: Changed
---
Patch pin bumps from the pin-freshness report (each image's tag and manifest digest moved together, all releases older than the 14-day cooldown): `wazuh` manager, indexer and dashboard images 4.14.9 to 4.14.11 (released 2026-11-25; `product.version` follows, and the `wazuh_agent` package pin moves with it: an agent is never newer than its manager and a test holds them equal), and `media-automation` Seerr 3.5.1 to 3.5.2 (released 2026-11-12; `product.version` follows).
