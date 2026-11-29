---
group: Fixed
---
role `vector`: the raw syslog relay to the manager forwards only lines from `vector_siem_syslog_allowed_senders` (addresses or CIDRs, required; an empty list or a /0 is refused). The manager credits every relayed line to the aggregator, so a forged router or host line from any other peer reached alerting unchallenged.
