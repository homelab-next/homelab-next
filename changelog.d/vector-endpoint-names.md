---
group: Added
---
Module `vector`: `vector_endpoint_names` (address to host name, empty by default) fills `src_endpoint.hostname` and `dst_endpoint.hostname` of a row when the source named no host. Exact address match, IPv4 and IPv6; row ids do not change; the sidecar reads the map at start and the role restarts it when the map changes.
