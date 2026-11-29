---
group: Security
---
role `model_store`: a promoted export is taken only after the trainer processes have stopped. Before changing a listed file the lock step scans `/proc` for any process holding it open for writing (or a writable shared mapping), waits up to `model_store_export_quiesce_wait_s` (default 30) and otherwise fails naming the holders with nothing taken, so a write descriptor that survives the ownership change can no longer alter hash-pinned weights. Read-only holders (an engine serving the export) are not counted.
