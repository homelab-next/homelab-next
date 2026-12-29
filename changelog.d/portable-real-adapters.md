---
group: Added
---
The S3, OpenBao and Technitium adapters can now export and import (ADR-0040 decision 6), off unless a target sets `portable`: buckets and objects as `object-tree`, KV version 2 secrets sealed for a named recipient, and the A, AAAA, CNAME and TXT records of a zone as `zone-file`. Each says what it leaves behind.  An import removes what the export does not hold: on a store in use that needs `allow_removal`, and an export that found nothing needs `allow_empty_export`. Proved on loopback stand-ins and run against real servers: OpenBao 2.7.3, Garage 2.5.0 and Technitium DNS Server 15.4.0.
