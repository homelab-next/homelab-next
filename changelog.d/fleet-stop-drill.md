---
group: Added
---
The fleet stop drill (ADR-0047 decision 11): `tools/fleet_stop_drill.py`, run by CI's new job `fleet-stop-drill`, stops the in-repository controller, gateway and broker with runs in flight and checks every requirement by itself; checklist row G-20. The broker's suite has the feature `fleet-stop` (broker contract 1.1). `hnx recovery ups plan` names each gateway and broker whose fleet stop is not in the plan, with the `--stop-point` to add.
