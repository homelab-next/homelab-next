---
group: Fixed
---
The upgrade playbooks of `caddy`, `dfir-iris`, `intelowl`, `keycloak`, `lakekeeper`, `openproject` and `wazuh` failed at their converge step: an image variable named itself as its fallback, a recursive template. The export ran, then nothing changed. An upgrade run by hand without `hnx_module_slice` is now refused instead of moving the containers out of their slice.
