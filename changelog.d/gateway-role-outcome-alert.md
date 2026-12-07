---
group: Added
---
LLM gateway `GET /metrics` (admin and telemetry keys): `hnx_gateway_requests_total{role,outcome}` (ok, refused, client_gone, error), `hnx_gateway_upstream_attempts_total{role,deployment,result}` and `hnx_gateway_usage_records_dropped_total`, every configured role and deployment starting at 0; the gateway registry row scrapes it with the telemetry reader's key. Module `modules/prometheus/`: alert `GatewayRoleAllFailing` (critical, group `hnx-gateway`): a model role with at least 5 failed calls and no success over 6h, for 15m (settings `prometheus_alert_gateway_role_window`, `_min_failures`, `_for`), with promtool unit tests. A decision role had answered every call 502 for five days unnoticed.
