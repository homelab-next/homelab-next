---
group: Added
---
`hnx modules check` refuses a placement whose footprint leaves less than its containers' memory limits under `MemoryHigh` (90 % of `memory_mb`): the check sums the literal `*_mem_limit` values in the defaults of the host role's roles and names the module, role, host and numbers (LL-735). The hardware-metrics role gains a `slices` collector (`hw_slice_memory_*`, read from the module slices' cgroup files) and the metrics service a `SliceMemoryThrottled` alert on a slice's `memory.high` events.
