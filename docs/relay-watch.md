---
summary: "The relay-watch job: a device not on the site's list using an overlay network's relays, what a finding does and what it cannot see."
summary_of: outline:sha256:6274e28fbe41c173
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# relay-watch: an unknown device on an overlay network's relays

A client of an overlay network learns its relays' addresses from the control server and connects
without a DNS lookup. This job looks in the lake for the connections instead.

```
hnx lake relay-watch --config FILE [--dry-run]
```

It reports a source inside the site's networks that is not on the list of known devices and either
reached an address of the vendor's public relay map (TCP 443, or UDP 3478), or looked up a control
server's name (weaker; a resolver asks for others and is left out by setting). STUN to any other
address is not reported: calls and games use it. Settings and exits: the module's docstring
(`homelabnext/lake/relay_watch.py`).

## What a finding does

At most two JSON lines per source address and UTC day in `findings_file`: one for a lookup alone,
and one more if a relay flow shows up later (never the other way). Each line:
`{"hnx_relay_finding": true, "srcip": ..., "day": ..., "sign": "relay" | "lookup" | "relay+lookup", ...}`.
The site has its log agent read the file and writes two SIEM rules of level 8 to 11, one for
`sign: lookup` and one for the rest, so that they are two records with their own titles, both listed
in `wazuh_alert_forward_rule_ids` (modules/wazuh): recorded in the case store, nobody paged.

## What it looks at

From the last day it examined, at least from yesterday and at most 7 days back; days further back
are said to be unexamined. A day counts as examined only after a run without another problem.
"Could not measure" includes: no rows of the flow sensor's connection log from a segment in 24
hours (a router's log lines in the same table do not count), and no DNS row at all.

`--dry-run` reads and judges and writes no finding (it may refresh the kept relay map).

## What it cannot see

* A known entry is an address, so each known device needs its address reserved at the router: without
  that the address can move to another device, which is then hidden from both signs.
* A device inside the site with a public IPv6 address: it does not count as inside, because
  `inside` names the site's own prefixes. A site that gets IPv6 adds its prefix there.
* A segment the flow sensor barely sees: no finding there means nothing.
* A client behind a router that translates addresses: the router is the source.
* A client that reaches its peers directly and never uses a relay or the control server's name
  inside the window.
* A relay the network runs itself, outside the public map.

Exit 100 ("could not measure") is never "nothing found". Alert on the age of `state_dir/checked`.
