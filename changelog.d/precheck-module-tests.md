---
group: Changed
---
`make precheck` now runs the tests of `tests/modules` that your changed roles, modules and tests can affect (for shared code CI still runs the rest), so a red module test shows before the push.
