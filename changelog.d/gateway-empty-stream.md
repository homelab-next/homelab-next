---
group: Fixed
---
gateway: a stream that ends, breaks or reports an error before any content is a failed attempt and the next deployment is tried (before, a role-only first chunk was enough to commit to the deployment, and the caller got an empty 200). A stream that fails after content now ends with an `upstream_stream_broken` error event, not a clean end, and is recorded as 502. A deployment that gives such an empty stream rests for 2 minutes (tried after the others); new metrics `hnx_gateway_upstream_empty_streams_total`, `hnx_gateway_upstream_broken_streams_total` and `hnx_gateway_deployment_resting`. Needs a new gateway image.
