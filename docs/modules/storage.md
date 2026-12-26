---
summary: 'Module manifest reference: no module reads or writes another module''s storage: what is refused, how a site lists an exception, what is not seen.'
summary_of: outline:sha256:0d31c9b773c157f1
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Modules: another module's storage

> Part of [the module manifest](../modules.md) ([[modules]])
> ([ADR-0027](../adr/0027-feature-and-provider-modules.md), accepted).

## Another module's storage

No module reads or writes another module's storage (ADR-0040 decision 2). Data crosses through a
slot's API, an event, the lake, or the owner's export. `hnx modules check` reads every text file of a
module (roles, templates, scripts, playbooks, registries, the manifest) and refuses:

- **a path** in another module's data root (`<data root>/<id>`), in a path its manifest declares, or
  in its compose project's folder, and a mount that holds one of these (`/var/lib`, say), read-only
  too. So a backup role cannot mount another module's root: the owner's export job does the backup.
  `<their data root>/export`, the exit copy, may be read;
- **a command in another module's container**: `exec`, `attach`, `cp`, `compose run` and the
  `community.docker` exec modules. In a task the target must be shown to be the module's own; a
  target nothing defines counts as own only when it names only the module's prefixed variables;
- **a database client aimed elsewhere**: `-h`, `host=`, `PGHOST`, `login_host` or a database URL
  that is not the guest itself or, inside the module's own containers, a service's name.

What is another module's comes from the declarations; there is no second list. A folder outside the
data roots that two modules declare is shared. Declaring cannot claim another module's data root.

A problem names the module, the file and the thing crossed. A site lists an exception, with why,
under the same name (`what`):

```yaml
grants:
  storage:
    my-module:
      - {what: /var/lib/hnx-modules/other/results, why: "reads its findings until it has an API"}
```

The generated egress policy opens a database's own port (a row with protocol `postgres`, or 1433,
1521, 3306, 5432, 6379, 9042, 27017) only along a `requires` or `prefers` edge to its capability,
never for a `svc:` target. A required slot with no row is refused at render when every port of its
provider would include a database's: the provider has a database row, or keeps a `database` dataset
and has no row at all. A provider with other rows is not asked for one, since a row is owed to the
site's registry and names a service.

An entry that excuses nothing is refused. The public tree's own exceptions are the `crossing:`
entries of `tools/module_state.allow.yml`; the modules of a public tree without that file are not
judged, and the check says so. `tools/role_lint.py` (RL017) applies the command and client rules to
a module's role.

Not seen:

- the data root itself named in a value (a list of roots a site's mounts may lie under, such as the
  automation module's table roots): it counts only as a mount or a command's argument;
- a command that writes or removes under another module's `export/`, which may be read;
- a path, container or host that only a run knows: a value the site or inventory sets, one a script
  or program computes, a `compose exec` in a script whose project is such a value;
- anything outside the module's directory, core roles it wraps included;
- a command run another way (`nsenter`, `kubectl`, `pct exec`, the engine's HTTP API);
- a database reached over HTTP or by a library, or with its host in an environment or config file
  the rules above do not name;
- what runs on the guest without the module's files saying so. The census `volumes` check and the
  egress policy are the checks on a running host.
