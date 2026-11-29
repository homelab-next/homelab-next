---
group: Fixed
---
The MISP role's attachment extraction (`hnx_misp.py files`) walks every path component through a directory descriptor opened `O_NOFOLLOW|O_DIRECTORY`, so a link the misp-core container planted at `files/<event>` can no longer send root-owned writes elsewhere on the guest (audit finding F44, CWE-59).
