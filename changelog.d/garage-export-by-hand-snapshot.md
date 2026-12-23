---
group: Fixed
---
Module `garage`, the `export` hook run by hand: `meta snapshot` gives up after 300 s while the server goes on writing, so the hook stopped there on a large store. It now runs the scheduled copy's own program (`hnx-export-run --snapshot-only`), which waits for the copy with the timer job's limit (`pre_exec.finish.wait_s`) and checks it before the data root is archived.
