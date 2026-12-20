---
group: Added
---
A container crash-loop alert now triages the host's crash-looping containers, read-only (PRJ-067 step 3). New `homelabnext.container_triage_collect`: runs `docker ps`, `inspect` and `logs --tail` (argv lists, time and byte limits, container names only from docker and matched strictly), keeps the containers that restarted, are restarting or unhealthy, and hands each to the deterministic classifier; `python -m homelabnext.container_triage_collect [--container NAME] [--record LEDGER]` prints the verdicts and can append them to a JSON-lines ledger. New broker action `container.triage` (tier `read`, handler `workflows/handlers/container-triage.sh`) and pack `crash-loop-triage`, rule D02 (shadow), triggered by `ContainerCrashLooping` and `ContainerRestartingRepeatedly`.
