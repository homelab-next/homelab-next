---
group: Added
---
A new module, `github-audit`: the organization's GitHub audit log, a closed list of fields, pulled every 15 minutes into the lake table `soc.github_audit` (opt-in: add it to `lake_writer_tables`; the timer is off until `github_audit_enabled`). [docs/github-audit.md](docs/github-audit.md).
