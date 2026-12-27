---
group: Fixed
---
leak scan: `--walk` now reports each `.git` and each link to a folder outside the scanned paths as not scanned, and a path named by the caller that is a symbolic link is resolved and scanned (a link to a folder reported clean before). config_leak_scan health therefore fails on a `.git` under its paths, such as etckeeper's `/etc/.git`, until `config_leak_scan_unscanned_accepted` names it. A file or folder name cannot read as the scanner's own line.
