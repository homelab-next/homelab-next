---
group: Fixed
---
`tools/orchestration_conformance.py` refuses (for `run` and `restart`) a `--work` directory that is not the caller's own, is a link, or is writable by its group or by everyone; `tools/migrate/catalog_register.py` refuses a bearer token over plain http to a non-loopback host and gains `--ca-file` for an https catalog with a private CA.
