---
group: Fixed
---
Scheduled copy of the object store's metadata (module `garage`): `meta snapshot` gives up after 300 s while the server goes on writing, so a sound copy was reported as a failed job and no archive was written. The export job now waits for the new snapshot folder's database to lose its journal (at most an hour), checks it and archives it (`pre_exec.finish` of role `compose_app`).
