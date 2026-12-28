---
group: Added
---
lake: a writer that reaches the query engine only (`make_insert_lake`): SELECT and INSERT on a table that exists, no catalog, nothing created. It keeps no batch ledger and no source mark. velociraptor's lake sender uses it: the site makes `endpoint_forensics.hunts` once, the login owns nothing, and the settings `velociraptor_server_lake_warehouse`, `..._lake_catalog_id` and `..._lake_catalog_bearer_ref` are gone; a site that still sets one is not told, the value is ignored.
