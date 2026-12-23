---
group: Added
---
Role `siem_agent_watch` (the `siem-agent` control) now reports changes it could not see before, in real time: a file of accepted SSH keys or a shell start file under any home, one made a moment earlier included (`siem_agent_watch_fim_account_roots`, `siem_agent_watch_fim_account_files`: only the named files are reported, never file contents), and `/etc/default`, where a service's variables are kept. Applying it restarts each agent once, and the files that already exist under the homes can be reported once as added.
