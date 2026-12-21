---
group: Changed
---
Rules `ContainerNotRunning` and `ContainerUnhealthy` (module `prometheus`) skip containers that have no Compose project and AssemblyLine's scaler-managed service containers (`privilege=service`, `app=assemblyline`), which the scaler stops when they are idle and which paged falsely (al_cape_1, al_badlist_1; LL-770). The `containers` collector of role `hardware_metrics` now also labels a container with its `app` and `privilege` Docker labels. A stopped `assemblyline-scaler-1`, a Compose service, still pages.
