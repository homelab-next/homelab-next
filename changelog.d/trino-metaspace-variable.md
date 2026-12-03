---
group: Fixed
---
modules/trino: the engine restarted about hourly with `java.lang.OutOfMemoryError: Metaspace` (six times in five hours on the lake host) because `jvm.config` hard-coded `-XX:MaxMetaspaceSize=256M`, which the lake writers' constant statements filled. The cap is now the variable `trino_max_metaspace_size` (a size like `1G` or `512M`, validated like `trino_heap`), default `1G`; the role refuses a container limit below heap + metaspace + 1.5 GB.
