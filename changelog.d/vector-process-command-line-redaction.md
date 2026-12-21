---
group: Fixed
---
The OCSF mapping redacts likely secrets from `process_activity.process_cmd_line` as rows are written to the lake, while preserving surrounding command text for hunting; the table stays TLP red.
