---
group: Added
---
Module `vector`: `vector_raw_only_sources` (IP addresses, empty by default) keeps the network monitor records (Zeek conn, http, dns) that a listed address opened, such as a vulnerability scanner's, in `raw_archive` only, with no typed row. SIEM rule hits, IDS alerts, sign-ins and records where the address only answers are unchanged. Left-out rows are counted per route (`raw_only` in the sidecar's status); a change of the list needs no restart.
