---
group: Fixed
---
The Wazuh agent role works on a guest with no way out: with the pinned agent already installed, a run does not refresh the package lists, and it keeps the installed signing key without a download when that file is exactly the export of the pinned keys, all present and none expired or revoked. Otherwise the key is fetched and checked as before.
