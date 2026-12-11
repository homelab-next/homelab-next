---
group: Added
---
`modules/suricata`: `suricata_capture_bpf_filter`, an optional tcpdump-syntax BPF filter put on every af-packet capture interface (empty, the default, captures everything; quotes, `;`, backslashes and newlines are refused). It keeps known bulk flows such as backup traffic to a NAS off the capture path. Those flows desynchronised the engine on 2026-12-06, and the 2026-12-07 thresholds only bounded the alerts that followed. Excluded traffic is not inspected.
