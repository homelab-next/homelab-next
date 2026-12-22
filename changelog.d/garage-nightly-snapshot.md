---
group: Changed
---
Garage: the nightly metadata copy archives only the snapshot the server has just written (`meta/snapshots/`, new tree option `newest: true`), no longer the whole `meta/` folder. That folder holds the live database, which a tar cannot copy consistently, and two snapshots, so the job read the database about three times over.
