---
group: Changed
---
lab-in-a-box, the controller runs the agent runner (ADR-0051 step 3): its sessions are a `/bin/sh` body under the development launcher, declared `unisolated: true`, so the controller serves on loopback in its container and `LAB_PORT_ORCHESTRATOR` is gone (the port is no longer published). The smoke's orchestration check runs its job API requests inside the container (`LAB_ORCHESTRATION_EXEC`, a `docker compose exec`), with the token read there from the controller's secret file and given to `curl` on stdin. ADR-0051's status records steps 2 and 3 as in.
