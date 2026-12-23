---
group: Added
---
modules/vector: a sign-in at the identity provider (modules/keycloak's event log) is a row of the `authentication` table with `auth_protocol` `sso`. `user_name` is the account's id, or `unknown`, never a name. In the provider's event lines a list of what stays decides (kinds, ids, address, error, counts); every other value reads `[REDACTED]` in every row, `raw_archive` included, because people type passwords into the name field by mistake and a line can carry any field of a profile.
