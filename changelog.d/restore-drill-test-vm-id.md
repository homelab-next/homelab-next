---
group: Fixed
---
The restore-drill namespace test reads the VM id from the restore's own `vm/<id>/` argument, so a temporary path containing the id no longer flips its result.
