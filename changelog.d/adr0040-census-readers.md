---
group: Added
---
The census role can now read the objects modules create in other systems (ADR-0040 plan step 10): SSO clients, DNS records, the names of secrets (metadata only, never a value) and a host's labelled firewall rules. Every reader is off until a site sets it up (`module_census_sso_reader`, `module_census_dns_reader`, `module_census_secrets_reader`, `module_census_firewall_become`); one that is set up and cannot read fails the census. `hnx modules check --running` then names a leftover or an unowned object.
