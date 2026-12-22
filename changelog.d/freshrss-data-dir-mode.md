---
group: Fixed
---
Module `freshrss`: the role sets `data/` to mode 0770, what the image's entrypoint makes it at every container start. A run after a start no longer reports `changed=1`.
