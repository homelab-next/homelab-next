---
group: Changed
---
modules/context, enrichment, orchestration, automation: each registry row now declares an example `public_hostname` (as the media module's does), so a site can route it through the edge with its own name and a `grants.public_routes` entry; without the grant the row stays internal.
