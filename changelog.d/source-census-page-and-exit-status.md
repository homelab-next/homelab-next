---
group: Fixed
---
modules/source-census: the census page is delivered to a plain-http notify endpoint when the site sets `source_census_notify_allow_plaintext` (default false), and a run with findings (exit 1) no longer fails the unit (`SuccessExitStatus=1`, with the new `success_exit_status` key of `fleet_units`); exit 2 and 100 still fail it, and an unexpected error now exits 100.
