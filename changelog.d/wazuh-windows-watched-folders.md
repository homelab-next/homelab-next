---
group: Added
---
wazuh: `wazuh_windows_watched_folders` (default none) lists folders that every Windows agent of the group `default` watches in real time in addition to what its own configuration watches, for example `D:\Shared\Archive`, so that a change to a decoy file placed there is reported at once. The role writes them into the manager's `shared/default/agent.conf` beside `wazuh_windows_event_channels`, under the same rules. A changed file goes to every agent of the group, and each of them restarts itself once.
