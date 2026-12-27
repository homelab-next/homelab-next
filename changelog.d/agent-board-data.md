---
group: Added
---
status hub: data for an agent board (`/board/runs.json`, `/board/events.json`; ADR-0067, proposed), signed-in only and summary tier only; its page is not built yet. Agent activity events may carry `engine` (claude, local, codex) and `workflow` (run, lane, role, lens, phase); schema `status/agent_activity` 1.1, event 1.3. The Claude Code hook reports each subagent as a session of its own, handles `SubagentStart` (add the hook entry) and takes `--engine` / `HNX_ACTIVITY_ENGINE`.
