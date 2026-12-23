---
group: Fixed
---
Module `raptor` 0.1.1: a run no longer fails at start with `PermissionError` on `src/out`. The role makes the three directories upstream creates inside its own tree on every start (only `out/`, its logs, is the service user's), runs write no byte code, and the health hook starts the framework as the service user (`hnx-raptor probe`), so an install that cannot run is red.
