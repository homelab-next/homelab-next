---
group: Fixed
---
Broker role: the remote peers' accounts are created before the manifest is installed and before any broker restart, and the staged manifest is checked against the host's accounts first; a manifest that names a missing account fails the play with the running broker and its manifest untouched (LL-724).
