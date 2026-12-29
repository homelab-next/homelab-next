---
group: Added
---
`hnx mcp catalog render --client orchestrator` writes network kinds (ADR-0051): the render spec's `network: {server: {url, addresses}}` says where a site runs a server (`url` defaults to the registry's; a `remote` record's is its own), and a profile granted it gets the grant. Refused: a record that needs a header, has per-instance parameters or speaks sse. A spec without `network:` renders the same kinds as before. The example catalog gains a fictional `uptime` server.
