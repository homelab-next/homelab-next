---
group: Fixed
---
lab-in-a-box: `smoke.sh --require-conformance` exits non-zero when any expected conformance capability did not run (no `hnx conform`, no suite shipped, or the stack failed first) and `report.json` lists each one with the reason under `conformance.missing`; the nightly and CI smoke steps use it. `smoke.sh` and `make lab-up` (`bind_guard.sh --ports`) now refuse to start, exit 5, naming the port, when a published `LAB_PORT_*` port is already bound on the host, so a smoke can no longer talk to another service on the same port.
