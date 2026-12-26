---
group: Changed
---
ADR-0040 step 6: `hnx modules check` refuses a module that names or mounts another module's storage, runs a command in another module's container or opens a database client against another host, and the egress generator opens a database's port only along a requires or prefers edge. A site's own modules that do any of this turn red on update, each named with the file and the thing crossed; fix it, or list it with why under `grants.storage` in the selection. In the egress policy a `svc:` target no longer opens a database row beside an API row (require the capability for it); a target that is only a database port, and a required slot with no row of a provider that has a database row (or a `database` dataset and no rows at all), fail to render.
