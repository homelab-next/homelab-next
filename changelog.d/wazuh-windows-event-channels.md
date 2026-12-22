---
group: Added
---
wazuh: `wazuh_windows_event_channels` (default none) lists event channels that every Windows agent of the group `default` sends in addition, for example `Microsoft-Windows-Windows Defender/Operational`, whose events a default agent does not send. The role writes the manager's `shared/default/agent.conf`, tests it with `verify-agent-conf` first, refuses to overwrite a hand-written file and does not restart the manager. A changed file goes to every agent of the group, Linux ones too (one `merged.mg` per group), and each of them restarts itself once; only Windows agents read the channels.
