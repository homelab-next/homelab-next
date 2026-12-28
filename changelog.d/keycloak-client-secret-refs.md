---
group: Added
---
module `keycloak`: `keycloak_client_secret_refs` names another secret store entry for single clients' secrets (a map of client id to reference), so a leaked one can be replaced under a new name where entries cannot be changed. Empty by default: the entry `idp/clients/<client>` as before.
