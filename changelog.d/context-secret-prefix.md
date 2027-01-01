---
group: Changed
---
The `context` role accepts its own secrets under a prefix of the store, one per environment, such as `secret:staging/context/admin-token`; a name outside the module's own part is still refused ([the module](../modules/context/README.md)).
