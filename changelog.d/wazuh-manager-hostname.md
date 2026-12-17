---
group: Fixed
---
modules/wazuh: the manager container has the fixed host name `wazuh-manager`, so its own events (agent 000) no longer carry a container id that changes with every new container. compose_app takes `hostname` (one lower-case label) for a service.
