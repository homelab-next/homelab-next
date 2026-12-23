---
group: Added
---
The Wazuh agent role takes an `http://` package repository as well as `https://` (still the default), for a guest behind an update relay that serves plain http only. The signing key passes the same pinned-fingerprint check and the apt source stays signed by it.
