---
group: Fixed
---
parley: the health check probes `/health` from `parley_health_from`, an inventory host that is one of `parley_clients` (the edge). The guest's admission table drops every other source, the guest itself included, so the probe from the guest always timed out. Left empty, the check confirms that the port listens on the declared address.
