---
group: Fixed
---
`modules/wazuh`: a changed indexer or dashboard account password now reaches the security index. The
indexer gets a new container when the accounts file is rewritten (it mounts that one file, so it kept
reading the old one), and the file's fingerprint is recorded only after `securityadmin`, so a run that
stopped in between is finished by the next one.
A host where a password change had already failed this way keeps the old account: delete
`config/internal_users.sha256` under the module's data root and run the role again.
