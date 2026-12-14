---
group: Added
---
module `llamacpp`: optional `llamacpp_startup_log_checks` (`[{line, every_match, timeout_s}]`), rendered into an `ExecStartPost` that runs the new `hnx-llamacpp-startcheck`. It reads only this start's journal (by `_SYSTEMD_INVOCATION_ID`) and fails the start unless each named log line appears within its timeout and every occurrence of it matches the required pattern (a model loaded in two pieces beside a projector loaded in one fails), or when the server exits first. The default is an empty list: no `ExecStartPost` and no change to the unit.
