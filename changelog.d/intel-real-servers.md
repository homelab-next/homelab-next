---
group: Fixed
---
- The `threat-intel`, `cti-graph` and `ioc-enrichment` adapters ran against real servers (MISP 2.5.54, Synapse Cortex v2.247.0, IntelOwl v6.7.0). MISP: soft-deleted records were silently missing for a role without `perm_sync` (the walk now refuses such an account: give the reading key a "read only" role with `perm_sync`), a TLP tag marked not exportable was not read, and a mail address was not found by lookup. Synapse: a domain was taken from its Unicode display form and could name another domain, and a TLP held in a property was ignored. A domain name with a sharp s, a final sigma or a zero-width joiner is now refused (`threat-intel` suite 1.0.2). The stand-ins behave as the servers did.
