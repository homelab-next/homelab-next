---
group: Added
---
`modules/suricata`: a timer (`hnx-suricata-metrics`, a catalogued fleet unit with a last-run record) writes the engine's capture counters (packets, kernel drops, `tcp.insert_data_normal_fail`) as node-exporter textfile metrics (`suricata_textfile_dir`, empty turns it off); the metrics service alerts on a drop ratio over 5 % for 15 minutes (`SuricataKernelDropsHigh`), on reassembly insert failures (`SuricataStreamInsertFailures`) and on a blind export (`SuricataMetricsBlind`). The health hook also reads `tcp.insert_data_normal_fail` (`suricata_max_insert_data_fail`, -1 only reports it). The `suricata_enroll` role no longer fails under `--check` when HOME_NET would change: it reports the change and stages nothing.
