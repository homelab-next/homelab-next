---
group: Added
---
- wazuh: `wazuh_software_inventory_agents` (off by default) writes the named agents' software and browser
  extensions (names, versions, extension ids) as textfile metrics, read from the manager's inventory.
- lake: the defence graph's `software_inventory` inputs turn such a query into `exposure` rows, so a
  machine's installed versions and extensions are known instead of `unknown`.
