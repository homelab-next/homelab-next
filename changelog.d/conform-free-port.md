---
group: Fixed
---
- The orchestration and edge conformance runs pick a port that no outgoing connection can be given in the meantime; a run failed with "Address already in use" ([ports.py](homelabnext/conform/ports.py)).
