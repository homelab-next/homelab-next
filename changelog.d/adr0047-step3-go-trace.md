---
group: Added
---
agent runs, ADR-0047 step 3, the package only: `orchestrator/internal/trace` reads and writes the trace context and run tokens in Go, held to the shared vectors, with the fuzz targets `FuzzRunToken` and `FuzzTraceparent`. The vectors gain cases and their descriptions now state the claim patterns and limits, the order of the checks and the refusal codes; the Python implementation behaves as before. The gateway does not use the package yet.
