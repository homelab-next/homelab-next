---
group: Added
---
`compose/lab-in-a-box/smoke.sh --cold-start` starts the stack tier by tier in the order of the recovery graph, stops it, starts it again the same way and runs the usual checks; `--power-cut` kills the containers instead and restarts on the dirty volumes (ADR-0042 step 9). In both, a row written before must read back, a tier that does not turn healthy stops the later ones, and `report.json` names the tier, the service and its last log lines. The nightly runs both in a job of its own (`lab-cold-start`); pull requests do not run it.
