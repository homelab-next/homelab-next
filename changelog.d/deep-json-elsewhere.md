---
group: Fixed
---
The Code Mode runner service, its relay, its client and `hnx codemode execute-client`, the context service and its command line, and the lake's readers of engine, catalog, probe and model answers refuse too deeply nested JSON as they refuse invalid JSON, instead of failing with a `RecursionError`.
