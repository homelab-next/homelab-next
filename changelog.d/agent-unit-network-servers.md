---
group: Added
---
Orchestration controller: a grants catalog kind can be a network MCP server (`url` with declared `addresses`) as well as a command. `hnx gen agent-units` writes it into the profile's grants file as `transport: http` and its declared addresses into that profile's unit template (`IPAddressDeny=any`, `IPAddressAllow=` the gateway, the named resolvers and the granted servers' addresses, each one plain address), and refuses a network server with no declared address, or with a name, a prefix, a zone, the unspecified or a multicast address (ADR-0051 decision 7, amended: declared, not resolved at the render). The exec runner refuses a session granted a network server.
