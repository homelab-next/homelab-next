---
group: Added
---
The provider half of the census of labelled kinds (ADR-0040 decision 3, plan step 10): the IdP provider lists its SSO clients (`keycloak_read.py`) and the DNS provider its records (`technitium_read.py`) by name and owner label, each through a read-only scoped identity that can ask for the listing only and never reads a secret or a record's data. Tested on recorded responses and fake transports, through `hnx modules gather` and the check. The role hooks that run them, and the firewall and secret adapters, follow.
