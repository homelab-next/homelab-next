---
group: Fixed
---
module `gitea`: a restore writes the database readable by the container's user only (`0600`), like every other restored file. Until now it was `0644`: the file holds the accounts and their password hashes. The data directory itself is `0750`, so other accounts could not reach the file; its group could.
