---
group: Fixed
---
`modules/suricata`: `suricata_af_packet_buffer_bytes` now sets `buffer-size` of the af-packet capture interfaces; the template had it fixed at 32768 and ignored the variable. The default is now that value (32768, it was 536870912 and unused), so the rendered file does not change; an inventory that sets the variable takes effect with this release. The accepted minimum is 4096.
