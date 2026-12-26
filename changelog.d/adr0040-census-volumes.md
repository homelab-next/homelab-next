---
group: Added
---
The census gathers `volumes` (ADR-0040 plan step 4): the folders, mount points and writable container binds under the module data root, and the named and anonymous volumes, by name only. `hnx modules check --running` flags one that no selected module declares; the selection's new `lab_volumes` lists what the lab keeps. The gatherer runs as root only where a site sets `module_census_volumes_become`; elsewhere a host whose connection user may not ask the container engine reports that part as not gathered. An unnamed volume of a selected module's container is a note, not a problem. A census from an older role has no volumes and is noted as not gathered.
