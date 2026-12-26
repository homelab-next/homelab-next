---
group: Fixed
---
The `tts` image starts again: since 2026-12-14 the server imported a file the image did not contain, so a rebuilt image ended at once with `ModuleNotFoundError`. A test now imports the server from exactly the files the image copies.
