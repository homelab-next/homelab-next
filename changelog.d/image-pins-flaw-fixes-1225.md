---
group: Changed
---
Newer container images where a registry scan of the old and the new image showed fewer flaws with a fix (HIGH and CRITICAL), each tag and manifest digest moved together and each release older than the 14-day cooldown: `prometheus` 3.15.1 to 3.17.0 (`product.version` follows) and its probe exporter 0.28.0 to 0.30.0; Redis 7.2.16 to 7.2.17 in `intelowl`, `stackstorm`, `documents` and `assemblyline`; in `media-automation` newer builds of the same application release for Lidarr, NZBGet, Prowlarr, Radarr and Sonarr, and qBittorrent 5.3.0 to 5.3.1. Sonarr's image build counter was restarted upstream, so its newer tag carries a lower `-ls` number.
