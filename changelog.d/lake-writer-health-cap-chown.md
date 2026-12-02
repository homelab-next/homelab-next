---
group: Fixed
---
module `lake-writer`: the health export unit failed every run at its last step, `shutil.chown` of the metrics temp file to the node exporter's user (`--owner`), because the unit's capability bounding set was empty and root without `CAP_CHOWN` cannot change a file's owner (`PermissionError: [Errno 1] Operation not permitted`). The unit now allows `CAP_CHOWN` and nothing else (still no DAC override, still `ProtectSystem=strict` with the textfile directory as its only writable path). A test ties the two together: a unit whose `ExecStart` passes `--owner` must hold `CAP_CHOWN`, and the writer unit keeps its empty set.
