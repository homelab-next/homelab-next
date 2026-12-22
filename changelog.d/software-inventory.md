---
group: Added
---
- wazuh: `wazuh_software_inventory_agents` (off by default) writes the named agents' software and browser
  extensions (names, versions, extension ids) as textfile metrics, read from the manager's inventory. Of the programs
  only those matching a pattern in `wazuh_software_inventory_products` are named, and only such browsers' extensions (default none).
- lake: the defence graph's `software_inventory` inputs turn such a query into `exposure` rows, so a
  machine's installed versions and extensions are known instead of `unknown`.
