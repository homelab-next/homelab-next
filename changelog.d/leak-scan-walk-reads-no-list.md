---
group: Fixed
---
leak scan: with `--walk` (the host scan of config_leak_scan) no list is read from the scanned folder. A `tools/published_media.json` planted there could keep a secret out of the report, or stop the scan.
