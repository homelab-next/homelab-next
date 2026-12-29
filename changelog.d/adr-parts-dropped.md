---
group: Changed
---
Parts of accepted decision records are dropped by the operator (ADR-0026, 0042, 0043, 0046, 0049, 0055, 0059); each record says which, why, and that it can come back, and nothing built is removed. In a "Status of the build" table a row whose state starts with "Dropped" now counts neither as built nor in the total (`hnx registers adr`).
