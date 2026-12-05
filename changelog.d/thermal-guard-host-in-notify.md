---
group: Fixed
---
Thermal guard: every notify message names its host, in the title (`[THERMAL <host>] warning`) and at the start of the message (`<host>: gpu 80C ...`). A page that said only "gpu 80C" could not be traced to a node when several nodes publish to one topic. Config `host` overrides the short hostname.
