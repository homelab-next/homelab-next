---
group: Fixed
---
Module `cape`: the restore hook can read the snapshot it restores. Its last step ran as the sandbox user, who cannot enter the export folder; it now runs as root, which reads the snapshot and writes each file as the owner of the results tree.
