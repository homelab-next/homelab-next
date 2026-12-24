---
group: Added
---
`compose_app` can watch a host's exports (`tasks_from: export_watch`): an hourly node-exporter textfile with the age of each expected export (an export that is not there is reported, not missing), and a daily load of one PostgreSQL export into a throwaway database of the same pinned image, without network, which counts tables and rows against the counts written down when the dump was made. A load that could not be tried is reported as not measured.
