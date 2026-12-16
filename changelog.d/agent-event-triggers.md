---
group: Added
---
workflows, event-driven agent starts (draft): the draft event `homelabnext.agent.handoff.requested` is the one contract for an agent, or a deterministic producer, asking another agent for work (ids, names and numbers only; the request is a note in the records; `depth` bounds a loop). Four packs use it: `agent-handoff` (H01, starts the asked agent), `agent-stale-rerun` (S01, re-runs an agent whose last good run is too old), and the reference packs `agent-escalate` (E01) and `agent-job-escalate` (E02, a job that failed twice), which file one escalation note through the new decision-table action `escalation.file` (site handler). H01 and S01 are pinned in `workflows/deploy.yml`; none is in the committed binding, a site binds them in shadow first.
