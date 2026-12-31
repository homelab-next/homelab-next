---
group: Added
---
Two more harmless detection checks, `udev-rule` (T1546.017) and `kernel-module-list` (T1547.006): each puts a comment-only file where such a persistence lives and removes it after five seconds ([detection checks](docs/detection-checks.md)).
