---
group: Fixed
---
A container that mounts one file now takes a new container in three more cases where it kept the old file: a changed object store configuration (garage), a reissued indexer certificate after the site's certificate names changed (siem), and a StackStorm pack config repaired after an edit on the host. One test reads every role for such mounts. The next run recreates garage once, even with an unchanged configuration, unless the site sets `garage_recreate_on_config_change: false`, which leaves the container alone and says when the file changed.
