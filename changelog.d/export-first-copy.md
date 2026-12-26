---
group: Fixed
---
compose_app: an export whose only fault is a part added to its job list after the last run says so (`hnx_export_waits_for_first_copy 1`) until the next daily run is due, 26 hours at most. `hnx_export_present` stays 0, so an alert that does not read the new series behaves as before.
