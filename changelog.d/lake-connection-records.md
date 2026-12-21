---
group: Added
---
Log pipeline: the network monitor's connection and web-request records (Zeek `conn.log`, `http.log`) that arrive through the SIEM now fill `network_activity` and `http_activity`, as `dns.log` already does. Until now only the sensor stream mapped them, so a site that ships the logs through its SIEM agent had almost no connections in the lake. Expect one row per connection; add `network_activity` to `lake_writer_dedupe_lookup_off_tables` before the upgrade on a busy network.
