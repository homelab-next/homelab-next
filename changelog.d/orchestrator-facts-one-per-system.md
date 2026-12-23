---
group: Changed
---
Orchestrator: the `[reference-facts]` block of a prompt covers the systems of the job's profile first (`reference_facts_file`): in the profile's order, each system that no chosen fact is about yet gets its best fact that fits, and the room left goes to the best matches to the task. Until now only the match to the task decided, so with the default limits a profile with many systems could get several facts about its first ones and none about the others. The limits, the settings and the file are unchanged, and the choice still depends on nothing but the file, the profile and the task.
