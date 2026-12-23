---
group: Fixed
---
`searxng`: a search that finds nothing but encyclopaedia pages now fails the health hook (the old probe query passed while every web engine refused the service). `searxng_canary_textfile_dir` (off by default) adds a timer that asks a few fixed questions three times a day and writes `searxng_canary_*` metrics for a lab check; engines the product ships inactive can now be switched on with `searxng_engines_enabled`.
