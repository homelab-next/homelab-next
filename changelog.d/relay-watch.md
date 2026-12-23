---
group: Added
---
`hnx lake relay-watch` reports a device that is not on the site's list and uses an overlay network's relays: flows to the addresses of the vendor's public relay map, or a lookup of the control server, at most two JSON lines per source address and day (a lookup, then a relay flow). "Could not measure" is its own exit (100). The SIEM module's new `wazuh_alert_forward_rule_ids` (default empty) forwards named rules below the forward level, so such a finding is recorded without a page. `det:derp-relay-from-unknown-lab-guest` now says what it cannot see: a client of the overlay network never looks a relay name up, so it does not cover that case.
