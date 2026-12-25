---
group: Security
---
Modules `raptor`, `ghidra` and `technitium`: the restore steps that run as root now write as the owner of the folder they restore into. Root reads the snapshot or archive; folders and files inside the service user's tree are created with that user's rights only. Restored files keep their modes; in `raptor` their group is now the results tree's group, as a run's own files have it, and restored folders belong to the service user.
