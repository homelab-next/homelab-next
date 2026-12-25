---
group: Changed
---
`make precheck` takes turns: outside CI one run per 16 CPUs of a machine at a time (at least one), and the others wait in the kernel's queue and say so. Two runs at once pushed gates over their time limits, so a correct change came back red. `PRECHECK_SLOTS=N` sets another number, `PRECHECK_SLOTS=0` does not wait.
