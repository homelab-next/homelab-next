---
group: Fixed
---
StackStorm: with `compose_app_export_timer` on, its MongoDB now gets a nightly dump (`export/db/st2-database/`). The dump timer finds only PostgreSQL and MariaDB by itself, so this database had none: the module's job runs `mongodump` in the database's container into `export/nightly/` first and archives it. The export the upgrade and restore hooks use (`export/mongo/`) is untouched.
