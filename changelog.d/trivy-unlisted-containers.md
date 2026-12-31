---
group: Fixed
---
- The package scan fails its job when a container engine cannot list its containers, and the snapshot names it in `not_scanned`; before, every image then read as free of flaws ([`modules/vulnerability-intake`](../modules/vulnerability-intake/README.md)).
