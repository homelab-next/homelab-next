---
group: Fixed
---
Rule `ContainerUnhealthy` (module `prometheus`) no longer fires for a stopped container, which Docker reports as unhealthy whatever it read before: one that should run is `ContainerNotRunning`'s, one whose restart policy does not keep it up (`no`, `on-failure`) raises neither alert, whether it was stopped or crashed. A container with no running series still alerts.
