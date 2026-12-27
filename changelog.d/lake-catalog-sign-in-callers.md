---
group: Added
---
Modules `nifi` and `lab-checks`: optional OAuth2 client credentials for the Iceberg REST catalog
(`nifi_catalog_*`, `lab_checks_catalog_*`), off by default, so that the catalog's sign-in can be
switched on. A NiFi flow's catalog service still has to be set to use them.
