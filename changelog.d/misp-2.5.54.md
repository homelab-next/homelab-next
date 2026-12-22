---
group: Security
---
Module `misp`: MISP v2.5.54 (security release). Upstream now ships the web server apart from the application, so the role runs a fifth container, `misp-nginx` (pinned by digest, unprivileged), and the application runs as uid 33 with no web server of its own. An existing install upgrades in place with the upgrade playbook, which now also takes `misp_target_nginx_image`; a site that pins `misp_core_image` itself must move that pin, since the role no longer runs a version older than v2.5.53. The database schema version is the same in v2.5.44 and v2.5.54 (159), so this step runs one short data update and no long migration. An upgrade's export keeps its own copy (`export/pre-upgrade-*`), which the operator deletes. The guest needs `openssl`.
