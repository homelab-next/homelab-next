---
group: Added
---
`auditd`: an opt-in rule group `commands` records every program root executes in a non-root account's login session (not direct root logins), with its arguments (key `privileged_exec`). Without it a Linux guest reports no command lines beyond `sudo`, `su` and module tools. It is not in the default set, because arguments can hold secrets: the normalized `process_activity` row masks secret values it recognises in text arguments, the audit log and the raw event archive mask none of them.
