---
group: Added
---
The status hub's Kanban column `rfi` (Open RFIs/Tasks) is filled again: `hnx status rfi-feed` exports a vault snapshot's open tasks and approved items as one small JSON file (titles and metadata only; completion filed is marked), and the register pages show it in that column, soonest LTOV first and then the approved items oldest first, with the total in the column head. A feed that is missing, unreadable, an error document or older than two hours makes the column say "not measured" with the reason and age, never zero; the exporter's `--prom` gauges let an invariant compare the column's count with the snapshot. See `docs/status.md`, "The RFI column".
