---
group: Fixed
---
`hnx ssh-ca render`: the rendered SSH roles no longer allow a signing request to carry critical options. An empty `allowed_critical_options` means "any" to the store, so a holder of a role's sign capability could request `source-address: 0.0.0.0/0` and drop the range the role binds its certificates to; the role's default source range now always applies.
