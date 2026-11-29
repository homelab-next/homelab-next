---
group: Fixed
---
`hnx mcp catalog render`: a runtime home that would combine profiles or lanes granted different servers is refused (a client reads a home's whole `mcp_servers` block for every session in it, so a reader would get the broker agent's servers). A spec output may name `profiles:` and `lanes:` to select what its home holds; `examples/mcp/clients/hermes.yml` now renders one home per profile and lane (eight files, replacing `primary.yaml` and `fallback.yaml`).
