---
group: Added
---
modules/suricata: the role renders `threshold.config` from `suricata_thresholds` (tested by the deploy gate, applied to a running sensor with `reload-rules`). The default bounds the per-packet TCP stream-event rules (invalid ack, out of window, retransmission) to one alert per source per minute, so a desynchronised long flow (one SMB backup flow raised ~1,400 alerts/s for three hours on 2026-12-06) stays visible without flooding the alert log and the lake.
