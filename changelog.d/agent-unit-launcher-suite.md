---
group: Added
---
conformance/agent-runner: the unit launcher's checks (a session reads nothing of the controller's or a sibling run's, an OOM kill is a resource limit, a stop is killed-by-controller, the polkit rule allows only start and stop of run units, an agent user has no linger, at, cron or bus access, and a cancel ends a session that tried systemd-run --user) and its ten defective launchers, run as root on systemd 257 or later with polkit (conformance/agent-runner/test_conformance_agent_runner_unit.py, on a host made by conformance/agent-runner/unit-host.yml).
