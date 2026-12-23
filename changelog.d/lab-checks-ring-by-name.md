---
group: Added
---
modules/lab-checks: an upper limit for the priority of every message of the invariants runner (`lab_checks_notify_priority`, unset by default), and a list of criteria that ring all the same (`lab_checks_ring_checks`, with a topic and a priority of their own, empty by default). A message that holds both kinds is split, and each topic owes only its own set. An id the register does not have is refused. `hnx invariants run` gets `--ring-id`, `--ring-cmd` and `--ring-channel`; update the runtime on the runner host before setting a list.
