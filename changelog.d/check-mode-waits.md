---
group: Fixed
---
`--check`: waits on a skipped command no longer run to their last retry (assemblyline's CAPE step; update-relay's health wait now asks once and shows the real state), lakekeeper's dry run no longer ends on a catalog answer it never asked for (its two reads run in check mode, its writes stay skipped), and assertions that judge a result a dry run skips are skipped with it. `tests/modules/test_until_check_mode.py` is red for a new one of either kind; the older uses it does not fix are listed in `tests/modules/check_mode_reads_left.txt`.
