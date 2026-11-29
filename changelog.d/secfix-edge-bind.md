---
group: Security
---
the plain-HTTP services (the alert webhook, the enrichment front, the context service, the orchestration controller, the StackStorm front) now bind loopback by default and their `validate` refuses a plain LAN address or all interfaces, through the new `hnx_edge_bind_problem` filter (`ansible/plugins/filter/hnx_bind.py`): the edge serves the TLS, and a site that reaches the listener over an overlay address names it in `<role>_edge_link_addresses`. The site's own rows add the edge route (a `public_hostname` and `grants.public_routes`), so consumers use the edge URL.
