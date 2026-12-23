---
group: Added
---
modules/vector: a sign-in at the identity provider (modules/keycloak's event log) is a row of the `authentication` table with `auth_protocol` `sso`. `user_name` is the account's id, or `unknown`, never a name; the names in the provider's event lines (`username`, `email`, `*_email`, `*_name`) read `[REDACTED]` in every row, `raw_archive` included, because people type passwords there by mistake.
