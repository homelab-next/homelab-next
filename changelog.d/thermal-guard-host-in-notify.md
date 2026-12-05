---
group: Fixed
---
Thermal guard: every notify message names its host, in the title (`[THERMAL <host>] warning`) and at the start of the message (`<host>: ...`), and a GPU reason names the hottest card: index, bus id, serial tail and memory (HBM) temperature, e.g. `gpu 81C (card 0 A1:00.0 sn ...1338 mem 87C)`. A page that said only "gpu 80C" could not be traced to a node or a card. Config `host` overrides the short hostname. The memory temperature is reported, not yet a threshold source.
