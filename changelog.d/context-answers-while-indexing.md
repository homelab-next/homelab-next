---
group: Fixed
---
The `context` service answers while it reindexes: changed documents are embedded with the store's lock free and swapped in at once, and `/ready` no longer takes the lock (before, a changed large document held every search and the readiness probe for seconds). The role also sets `OMP_NUM_THREADS=2`, so an embedding does not start one torch thread per CPU of the guest. Rebuild and redeploy the image; the thread setting applies with the role alone.
