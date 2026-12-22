---
group: Fixed
---
roles/ssh_hardening: after reloading sshd with a changed drop-in the role drops the open connection and signs in anew before it clears the owed reload, so settings that refuse new SSH sign-ins fail the run even with connection reuse (the role has no rollback).
