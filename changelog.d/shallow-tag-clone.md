---
group: Fixed
---
Modules `raptor` and `caldera`: a second run of the role no longer fails at the source clone (`'NoneType' object has no attribute 'startswith'`; ansible's git module crashes on a shallow tag checkout it has made itself), and an upgrade to another pinned tag over that checkout works. A checkout already at the pinned commit is left without contacting the remote; drift in tracked files is still put back.
