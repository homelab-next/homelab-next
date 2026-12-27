---
group: Fixed
---
- **Modules:** an installed `hnx` refused five criteria of this repository's own modules
  (`agent-facts`, `agent-ops`, `source-census`), so a site's module check and its renders failed.
  It now reads the list of older criterion commands from the tree the modules are in.
