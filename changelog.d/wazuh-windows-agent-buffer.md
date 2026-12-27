---
group: Added
---
wazuh: `wazuh_windows_agent_buffer` (default `{}`) sets the event buffer of every Windows agent of the group `default`, for example `{queue_size: 50000, events_per_second: 1000}`, so that a burst such as a vulnerability scan does not fill the packaged buffer. The role writes a `<client_buffer>` into the manager's `shared/default/agent.conf` beside the event channels and watched folders, under the same rules. A changed file goes to every agent of the group, and each of them restarts itself once.
