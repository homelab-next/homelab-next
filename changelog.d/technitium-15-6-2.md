---
group: Changed
---
- Technitium DNS Server 15.6.2 (from 15.4.0): closes cache poisoning, a DNSSEC bypass and several denial of service holes. Copy `config/auth.config` first: 15.4.0 does not start on the accounts file the new version writes ([technitium](../modules/technitium/README.md)).
