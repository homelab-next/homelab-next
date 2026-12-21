---
group: Added
---
`modules/suricata`: the sensor role takes a new `suricata_local_rules` list, each entry one Suricata rule on a single line, written to `local.rules` beside the suricata-update ruleset and listed in `rule-files` only when non-empty. Validation refuses a non-string entry, a newline (which would smuggle a second rule) or anything past 4 KiB; the deploy gate (`suricata -T`) parses every rule. Sites that never set it stay byte-identical.
