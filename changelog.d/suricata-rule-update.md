---
group: Fixed
---
`modules/suricata`: the rules were fetched at install only. A daily timer (`hnx-suricata-rules`, a catalogued fleet unit with a last-run record) now runs `suricata-update` and `reload-rules`, a converge fetches at once when the rules are older than `suricata_rules_max_age_hours` (72), the health hook fails on older rules and the metrics export says when they were fetched. The package's own `/etc/logrotate.d/suricata` is removed and the module's rule covers the two eve logs and every `*.log`: with both, logrotate failed on every run.
