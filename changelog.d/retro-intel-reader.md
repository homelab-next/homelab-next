---
group: Added
---
Retro (PRJ-076 R3): `homelabnext/retro/intel.py` reads detection-flagged indicators from the threat-intel service above a per-type id watermark, one page at a time with lean parameters and warning lists enforced, over verified TLS with no unverified path. The watermark moves only after the batch is stored; a first run starts at the current highest id and reads no history.
