---
group: Fixed
---
roles/nftables_host: after loading a changed ruleset the role drops the open connection and signs in anew before it clears the owed load, so rules that refuse new SSH sign-ins fail the run even with connection reuse (the role has no rollback).
