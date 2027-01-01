---
summary: 'Role interface version 1: argument specs, entry-point hooks, defaults, registry service names, inventory groups, compose_app, linter rules, timers, scaffolds.'
summary_of: outline:sha256:b62367155d6c7d5a
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Role interface (version 1)

Every service role in HomelabNext implements one interface so that a role can be
swapped, health-checked, backed up, upgraded and exited without reading its
internals. The interface is enforced by `tools/role_lint.py`; the reference
implementations are `ansible/roles/example_service` (a plain service) and
`ansible/roles/compose_app` (a generic docker compose application).

## 1. Inputs: `meta/argument_specs.yml` is mandatory

Ansible validates the file natively, before any task runs. The linter requires:

* an `argument_specs` entry for `main` **and** for each hook below (entry points
  are tasks files, so `tasks_from: backup` is validated against `backup`);
* every option has `type` and `description`;
* `main` declares at least one `required: true` option. By convention it is
  `<role>_logical_id`, the service's id in the registry; it has no default;
* every key in `defaults/main.yml` is an option of `main`, and every optional
  option has a default (RL007).

## 2. Entry points (hooks)

| File | Contract | Idempotent | Mutates the service |
|---|---|---|---|
| `tasks/main.yml` | converge the service to the declared inputs | yes | yes |
| `tasks/health.yml` | fail unless the service is healthy now | yes | no |
| `tasks/readiness.yml` | fail unless every dependency is reachable | yes | no |
| `tasks/backup.yml` | declare/write what a backup must capture (a manifest) | yes | no |
| `tasks/restore.yml` | restore data from `<role>_restore_source` | yes | data only |
| `tasks/upgrade.yml` | validate a pinned version bump and record it | yes | state file only |
| `tasks/export.yml` | write the open-format exit copy to `<role>_export_dir` | yes | no |

Every task in a hook file carries the hook name as a tag (RL008), directly or
through an enclosing `block`, so `--tags health` works across all roles.
Invoke a hook with `ansible.builtin.include_role: {name: X, tasks_from: health}`.

A hook that cannot be implemented yet still exists and says so explicitly
(see the `hnx new role` scaffold); a missing file is a lint failure (RL003).

## 3. Defaults conventions

* Every variable is prefixed with the role name (`example_service_port`), RL006.
* No secret has a literal default (RL010). Secrets come from the secrets
  capability at run time.
* No IP literal anywhere in `defaults/`, `vars/`, `tasks/` or `templates/`, apart
  from loopback and the unspecified address (RL004), and no hostname literal in
  `defaults/`, `vars/` or `tasks/` (RL005). Variables whose name ends in
  `_image`/`_repository` are exempt from RL005 because they are covered by RL009.
  A distribution package name can read like a hostname (`containerd.io`), so RL005 skips a
  name on its reviewed list (`PACKAGE_NAMES` in `tools/role_lint.py`; adding one is a reviewed
  change) when it is the name of a whole package spec (`name` or `name=version`) where it can
  only be a package: the `name`/`pkg`/`package` argument of a task's own `apt`, `package` or
  `dpkg_selections` module, and a role variable named `*_package`/`*_packages` (a list of specs,
  or of mappings whose `name` is one). Any other value there (`nas.example.internal`), and a spec's
  version, is still scanned.
* Container images are pinned by tag and `sha256` digest, never `:latest` (RL009). The one exception is an image that is DATA its upstream republishes and prunes (a vulnerability feed): a trailing `# rl009-floating: <reason>` on its line waives the digest, never the tag.
  `compose_app` goes further: see section 6.
* A task that uses a secret-looking variable carries `no_log: true` (RL011). No
  `shell` or `raw`, and no `command` given a templated free-form string: use `argv`
  (RL012); a `script` `cmd` or an `expect` `command` (a shell, or a shell-like split, reads it)
  may be templated only when every expression ends in `| quote`. TLS validation is never turned off (RL013). No privileged container or
  container-runtime socket (docker, containerd, podman, CRI-O) in `defaults/`, `vars/` or
  `templates/` (RL014).
* Versions are pinned; in real use they come from the registry row.

## 4. Service names come from the registry

A role refers to other services by **logical id** and resolves them at run time:

```jinja
{{ lookup('hnx_registry', 'query-core', field='url') }}   {# scheme://host:port #}
{{ lookup('hnx_registry', dep, field='host') }}           {# host / host_id / port / url / capability / public_hostname #}
```

`ansible/plugins/lookup/hnx_registry.py` is a deliberately small stand-in that
reads the file named by the inventory variable `hnx_registry_file`
(`ansible/inventory/example/registry.yml`). The registry resolver replaces it
behind the same name and arguments. `field='host'` and `url` name the alias a client reaches a service by;
to ask where a service is placed (is it on this host), use `field='host_id'`, the row's logical host id. Moving a service changes the registry,
never a role.

Secrets are named the same way, by reference, and resolved on the controller only in a task
that carries `no_log: true`:

```jinja
{{ lookup('hnx_secret', wazuh_agent_enrollment_ref) }}   {# secret:siem/enrollment-password #}
```

`ansible/plugins/lookup/hnx_secret.py` reads `HNX_SECRET_<NAME>` (the registry's delivery
variable) or `<hnx_secrets_dir>/<name>`, and fails on a missing or empty secret. A role's
default may be a reference (`secret:<name>`), never a value.

A task may hand a secret to its command in `environment:`. Ansible's own sudo plugin writes such
values on the command line, which sudo logs on the target, `no_log` or not, so `ansible.cfg` uses
`become_method = hnx_sudo` (`ansible/plugins/become/hnx_sudo.py`), which gives them to sudo as its
environment. A private overlay's `ansible.cfg` does the same with the checkout's plugin. Never give
a secret a variable name that sudo sets or removes itself (`PATH`, `LD_*`, `PYTHONPATH`; the
plugin's `STAYS` has them all): those stay on the logged command line.

A role that writes guests' addresses into a product's configuration holds them to the guest
model's own rules with `ansible/plugins/filter/hnx_address.py`:

```jinja
{{ suricata_enroll_guests | hnx_enroll_address_problems }}   {# [] or one message per problem #}
```

Every address is parsed, never pattern-matched: canonical (no IPv6 zone id `%scope`), never
loopback, link-local, multicast, reserved, a cloud metadata address or IPv4 written inside IPv6;
`ip` IPv4; an extra
address inside the row's `subnet` (the guest's zone, which the baseline playbook carries) or the
shared range a tailnet uses, and, in a hand-written row with no `subnet`, private, shared or
documentation space only; an IPv6 extra never an anycast address of its /64 (the subnet-router
one, or one RFC 2526 reserves at its top), and inside the row's `subnet6` (the zone's IPv6 prefix,
site 1.4, carried when the zone gives one; itself held to the site's prefix rules: canonical, a /48
to a /64, unique-local or global unicast less the IETF protocol assignments 2001::/23, the retired
6bone 3ffe::/16 and the reserved 2000::/16, never one
that writes IPv4 inside IPv6), else unique-local or documentation. An unusable `subnet` holds no
extra address, and an unusable `subnet6` no IPv6 one. `ansible.cfg` names `plugins/filter`
beside `plugins/lookup` (and a private overlay's names the checkout's).

The filter re-implements those rules with the standard library (the controller need not have
`homelabnext` installed); `tests/roles/test_hnx_address_parity.py` runs one corpus through both and
fails on any difference, so a hand-written row is never held to looser rules than the generator's.
A row also carries the zone's `gateway` and `dhcp_range` (`[first, last]`) when the zone gives them, and an IPv4 extra address that is the gateway or inside the pool is refused; a hand-written row without them is judged as before.
What one row cannot show it cannot check: whether another zone's subnet or prefix holds the
address, or whether two zones' prefixes overlap. And a row's `subnet` and `subnet6` are a sanity
check, not proof that the zone owns them: the filter trusts the row to name its own zone. IPv4
caps a `subnet` that reaches public space at a /24; IPv6 has no such cap, since the site model
numbers a zone from a /48 to a /64 of global space, so a hand-written row may claim a public /48
and have the sensor count the addresses in it as its own. Rows that carry a global `subnet6`
should come from the baseline playbook, where `hnx site validate` and guest validation stand
behind them.

## 5. Capability inventory groups

Playbooks target capabilities, not machines:

`cap_siem cap_lake cap_query cap_inference cap_edge cap_idp cap_secrets
cap_orchestration cap_broker cap_cases cap_tip cap_monitoring cap_decision
cap_nifi cap_sensor cap_scanner cap_backup`

`cap_sensor` (the network sensor), `cap_scanner` (the internal assessment scanner) and
`cap_backup` (the backup host, where restore drills run) are the product hosts of the centrally
applied baseline controls (ADR-0016 decision 7): their roles run once there and receive the
guests to enroll as `<role>_guests`.

Every capability also has a derived group, `cap_<capability>` with `-` as `_`
(`homelabnext.compute.model.group_for_capability`): for example `cap_context` and `cap_projects`
(the project-management tool's host, OpenProject in `docs/projects.md`).

**Who may join a group** (`hnx guests validate --registry`, ADR-0039 decision 7). A group is
bound to a capability when it is that capability's derived name: `cap_inference`, `cap_edge`,
`cap_idp`, `cap_secrets`, `cap_orchestration`, `cap_broker`, `cap_cases`, `cap_monitoring` and
`cap_backup` among the named groups. When the registry places a row of that capability, only a
guest on a host carrying that row may join it. When the registry places no row of it, the group
is free to join: nothing in the registry says where it belongs. The other named groups
(`cap_siem`, `cap_lake`, `cap_query`, `cap_tip`, `cap_decision`, `cap_nifi`, `cap_sensor`,
`cap_scanner`) name no registry capability, so they are always free to join. A free group still
receives its playbooks, several of them the sensitive ones (secrets, identity, the broker), so
joining one is a reviewed change of the guest file like any other: the registry check does not
gate it.

`ansible/inventory/example/hosts.yml` shows the layout (hosts under the reserved
`example.internal` domain). Moving a capability to another guest is a group
membership change. `role_lint.py --playbook X --inventory Y` fails a playbook whose
`hosts:` names an inventory host or a literal address (PB001).

## 6. `compose_app` spec rules

`compose_app` needs a container engine on its host. The core role
[`docker_engine`](../ansible/roles/docker_engine/README.md) installs one: Docker Engine from the
vendor's signed repository (its key is accepted only by a pinned fingerprint), every package pinned
and held, and a `daemon.json` checked by `dockerd --validate` that bounds container logs. Apply it
first on a `compose_app` module's host.

`compose_app_spec.services.<name>` is validated before anything is rendered:

* `image` is the repository only (no tag, no digest); `tag` is mandatory and not
  `latest`; `digest` is mandatory and matches `sha256:<64 hex>`; the rendered
  reference is `repo:tag@digest`.
* The all-zero digest is a **placeholder**: refused unless
  `compose_app_allow_placeholder_digest: true` (development only; CI should never
  set it).
* `healthcheck.test` is mandatory for every service; `depends_on` entries must
  name services in the spec and render as `condition: service_healthy`.
* Logging is bounded (`json-file`, size and file count; a service that sets `log_driver: journald`
  is bounded by the host journal's limits instead), restart policy defaults to
  `unless-stopped`, ports and secrets are never defaulted.
* Only the documented service keys are accepted, and every scalar is rendered
  JSON-quoted, so no value can add YAML of its own. The tag must match
  `^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`.
* Every service gets `security_opt: [no-new-privileges:true]` and `cap_drop: [ALL]`;
  `cap_add`, `user`, `read_only`, `mem_limit`, `pids_limit` (most processes and
  threads), `devices` and `group_add` are optional per service.
* `devices` is how a container gets a GPU, and nothing else: each entry is a DRM render node
  (`/dev/dri/renderD128`, the host's path is the container's) or a CDI GPU name
  (`nvidia.com/gpu=0`, `nvidia.com/gpu=all`); a disk, `/dev/mem`, a control node or any other
  device is refused. `group_add` lists supplementary groups by number (the render group's id on
  the host, which does not resolve by name inside an image), never 0. A GPU container still gets
  `cap_drop: [ALL]` and `no-new-privileges`.
* `ulimits` is optional and accepts only `memlock` (for a model server that pins RAM for its GPU) and `core` (0: no core dumps); `-1` for unlimited, or a number of bytes; soft and hard are the same. Output is byte-identical without it.
* `stop_grace_period` is optional: how long a stop or a recreate waits before the runtime kills the
  service (`600s`, `10m`, `1h`; the runtime's default is 10 s). Set it on a database. Output is
  byte-identical without it.
* `tmpfs` is a list of RAM-backed mounts, `[{target, size_bytes, mode, uid, gid, exec}]`, rendered in the compose
  long syntax (`type: tmpfs`, `tmpfs: {size, mode}`) after the service's `volumes`. `target` is an
  absolute, canonical container path (not `/`) that equals, lies inside or contains no other mount
  of the service (a volume's container path, an anonymous volume, another tmpfs); `size_bytes` is an
  integer from 4096 to 1 TiB; `mode` is optional, a quoted string of three octal digits with an optional leading 0 or
  1 (`"1777"`, docker's default, `"0700"`, `"755"`; a bare number is refused, YAML would read it as decimal;
  setuid and setgid bits and a mode of 000 are refused). A target may not be `/proc`, `/sys`, `/dev`,
  `/etc`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`, `/libx32`, `/usr`, `/run`, `/var/run`, `/boot` or lie under them
  (`/dev/shm` itself is allowed). The
  template writes the mode with a leading 0 because compose reads the number itself. The pages
  live in the container's memory cgroup, so a `mem_limit` must leave room for them, and a full
  tmpfs fails the writer, not the host. This is what lets a service run with `read_only: true`:
  its scratch directories (`/tmp`) are tmpfs mounts. Output is byte-identical without it.
  `uid` and `gid` (optional, non-negative integers) own the mount and `exec` (optional bool,
  default false) drops `noexec`; each `uid`/`gid` must equal the service's own `user:` (a numeric
  `uid:gid`), so a service is never given a mount owned by someone else. Such a mount (and any `exec`
  one) cannot be written in the long syntax, which has only `size` and `mode`, so it is rendered in
  the service-level short form (`tmpfs: ["/run:exec,uid=1000,gid=1000,mode=0755,size=16777216"]`);
  every other mount keeps the long syntax. **Exactly one denied root is opened, `/run`, and only when
  both `uid` and `gid` are set to the service's own non-zero user:group.** Why: images that start
  as a non-root `user:` and run an s6-overlay init (LinuxServer.io qbittorrent, nzbget, the \*arr
  apps) need `/run` writable by that user, while docker mounts it root-owned and they crash-loop
  with "/run belongs to uid 0". A root service, a service with no numeric `user:`, a mount owned by
  another id, `/run/<sub>`, `/var/run` and every other denied root stay refused
  (`compose_app_tmpfs_owned_exact` in `vars/main.yml`, tested in `tests/roles/test_role_render.py`).
* Ports are always `host_ip:host_port:container_port`; nothing binds all interfaces
  by omission.
* Secrets never go in `environment` (a secret-looking key is refused unless it ends
  in `_FILE`). They go in `compose_app_secret_env`, which the role writes to
  `secrets/<service>.env` (mode 0600, `no_log`, no diff) and passes as an `env_file`.
* Every value is written with `$` doubled (`$$`), so docker compose never interpolates the
  deploy host's environment into `docker-compose.yml`, and a volume holding `$` or a source starting with `~`
  is refused outright (`${X:-/}:/host` is the host root once compose has read it). The spec is
  the literal text the container gets: write `$HOME`, not compose's own escape `$$HOME`, which
  the role writes as `$$$$HOME` and the container receives as `$$HOME`.
* Bind sources are an allow-list: a host path is mounted only under `compose_app_bind_roots`
  (the application's own directory and data directory by default; never a host-wide directory
  such as `/etc`, `/var` or `/srv`) or when it is listed on its own, with a reason, in
  `compose_app_bind_extra` (`[{path, reason}]`). A `./relative` source, a named volume and an
  anonymous volume (a container path alone, `/var/lib/app`) need neither. The application
  directory itself (`.`, `compose_app_dir`) and its `secrets/` directory are the exception: they
  hold every service's 0600 env file and the rendered compose file, so mounting them (or reading
  one as an `env_file`) needs their own `compose_app_bind_extra` entry.
* An `env_file` is a host path as well: compose reads it on the deploy host, usually as root, and
  hands its contents to the container. Its path follows the bind-source rule (relative to the
  project directory, under `compose_app_bind_roots`, or listed in `compose_app_bind_extra`;
  canonical, no `$`, no leading `~`), so `/etc/shadow` or another application's
  `secrets/<service>.env` is refused. Its **contents are interpolated** from the deploy host's
  environment, unlike `docker-compose.yml`: `A=${HOME}` and `A="$HOME"` both reach the container
  as the deploy user's home. Single-quote a value (`A='${HOME}'`) or write `$$` to keep it literal,
  as the role does for `compose_app_secret_env`. Everything else (`/etc`, `/proc`, `/dev`, `/boot`, `/root`, `/run/systemd`, the D-Bus
  and buildkitd sockets, another runtime's state) is refused.
* A volume's bind source must be canonical (no `//`, no `.` or `..` component other than a
  leading `./`, no trailing `/`): compose passes `/.`, `//` and `/var//lib/docker` through
  unchanged and the kernel reads them as `/` and docker's state.
* The bind checks read the text of a path; they do not resolve symlinks. A bind root that is
  itself a symlink, or a symlink a container plants in its own data directory that another
  service's spec later mounts by sub-path, is followed by docker at `up`. Keep the roots real
  directories, and do not mount one service's data directory into another by sub-path.
* A privileged container or a dangerous `cap_add`, a container-runtime socket or state
  directory (docker, containerd, podman, CRI-O; or host root, `/run`, `/var`) bind mount, and an
  explicit root `user` (the user or the group `root` or zero in any spelling: `0`, `00`,
  `000:0`, `root:root`; the root group alone, `1000:0`, needs `compose_app_allow_root_group`,
  for images built to run as an arbitrary uid in group 0) are refused unless
  `compose_app_allow_privileged`, `compose_app_allow_docker_socket` or
  `compose_app_allow_root` is set. A service with no `user:` runs as its image's default user,
  often root: set `user:` to a non-root id.
* A service may have a fixed address on the project's pinned network (`ipv4_address`, with
  `compose_app_network_subnet` set): a host address of that network, not its network address, its first
  host (docker's bridge) or its broadcast address, on a service with no `network_mode`, and no other
  service's. A caller on the guest whose address filter is applied after docker's DNAT of a published port
  (a systemd unit's `IPAddressAllow=`) can then be allowed that one address.
* A service may have a fixed host name (`hostname`, one lower-case label) instead of its container id, for
  a program that names its records after its host; not beside `network_mode`.
* A service may have fixed host entries (`extra_hosts`, full lower-case host names mapped to IPv4
  addresses), for a name whose DNS answer the container cannot use; no single label (it would hide a service
  of the project), no `host-gateway`, not beside `network_mode`.
* A service may share another service's network namespace (`network_mode: service:<name>`, the only
  accepted form, naming a service of the same spec that has no `network_mode` of its own): the sharer must
  list that service in `depends_on` (it starts only once the owner is healthy) and publishes no `ports`
  (the owner does), so with the owner down it has no route at all (a VPN client's kill-switch). `init`
  (boolean) runs a minimal init as PID 1. The `devices` allowlist also admits the tunnel node
  `/dev/net/tun`, and `compose_app_allow_net_admin` permits `NET_ADMIN` in `cap_add`, and no other capability
  the dangerous list refuses (that one is `compose_app_allow_privileged`).
* `compose_app_allow_docker_socket` by itself lets through only the docker socket
  (`/var/run/docker.sock`, `/run/docker.sock`). Another runtime's socket or state directory
  (containerd, podman, a rootless `/run/user/<uid>/docker.sock`, `/var/lib/docker`) needs the
  flag and its own `compose_app_bind_extra` entry; host root, `/run`, `/var` and `/var/lib` cannot
  be listed, so they stay refused.

Developer follow-ups (review 2): the health hook now asserts every `compose_app_spec` service has a
running, healthy container. Closed (ADR-0042 decision 2, ADR-0040 step 3): the backup manifest resolves
`./` bind sources against the compose directory and names every named volume (`named_volumes`), and the
dump manifest records, for each dump, the owner, group and mode a restore sets, the image digest and
engine version that wrote it, and a row-count fingerprint for the two SQL engines and SQLite. A manifest
written before this has none of these fields and is still read.

## 7. Linter rules

| Rule | Meaning |
|---|---|
| RL000 | invalid YAML |
| RL001 | `meta/argument_specs.yml` missing |
| RL002 | missing entry point / required input / `type`+`description` |
| RL003 | hook file missing or empty |
| RL004 | IP literal |
| RL005 | hostname literal |
| RL006 | variable not prefixed with the role name |
| RL007 | defaults and argument_specs disagree |
| RL008 | hook task not tagged with the hook name |
| RL009 | container image not pinned by tag and digest |
| RL010 | literal default for a secret-looking variable |
| RL011 | secret-looking variable used in a task without `no_log: true` |
| RL012 | `shell`/`raw`, or `command` with a templated free-form string |
| RL013 | `validate_certs: false` |
| RL014 | privileged container, container-runtime socket (docker, containerd, podman, CRI-O) or a bind source spelled with compose interpolation (`$VAR`, `${VAR:-/}`, `~`) in defaults/vars/templates |
| RL015 | a role runs a known database image (postgres, mariadb, mysql, opensearch and kin) but declares no non-empty `<role>_recovery` mapping: the entries of the registry row's `recovery` block (service schema 2.17, ADR-0042) |
| RL016 | a `file` task that makes the shared textfile folder or sets its mode or owner (a `*_textfile_dir` or `*_scrub_metrics_dir` variable, directly or in a loop) without `when: not <stat register>.stat.exists`, the `stat` in the same task file: an existing folder is never chmodded or chowned, which would reset its ACL mask |
| RL017 | a role of a module runs `exec`, `attach`, `cp` or `compose run` in a container not shown to be the module's own, or opens a database client against another host (ADR-0040 decision 2; [what is not seen](modules/storage.md#another-modules-storage)); `hnx modules check` judges the same, and paths too. The lint knows no site, so it reports a crossing a site grants under `grants.storage` |
| PB001 | playbook targets a hostname instead of a capability group |
| PB002 | play without `hosts:` |

Exit codes: 0 clean, 1 findings, 2 could not run. `python tools/role_lint.py --list-rules`
prints the table. The test suite carries a compliant fixture and one defect
fixture per rule (`tests/roles/fixtures/`).

## 8. Timers: `fleet_units`

Scheduled work is declared once and rendered, never hand-written:
`homelabnext/generators/fleet_units.py` renders `hnx-<name>.service` and
`.timer` from a list. Rules: `OnCalendar` only, every calendar ends in ` UTC`,
`OnBootSec`/`OnUnitActiveSec` (and the other monotonic triggers) are refused, the
output is byte-for-byte deterministic. The reason for the ban: with
`OnBootSec` + `OnUnitActiveSec`, a boot trigger point that passes while the unit
was not runnable leaves the timer `active` forever and never firing again.
`pages_directly: true` adds an `OnFailure=` page unit; `replaced_by: <ref>` renders the
unit disabled, with `ExecStart=/bin/false`, and marks it retired in `fleet-units.manifest`.

Every value must be a single line: a control character or a trailing backslash in any field is
refused, because either one lets a value add or swallow unit directives. Services are sandboxed
by default: without `user:` a unit runs as `DynamicUser=yes`, `user: root` needs
`run_as_root: true`, and every service carries `NoNewPrivileges`, `ProtectSystem=strict`,
`ProtectHome`, `PrivateTmp`, `PrivateDevices`, the kernel and cgroup protections,
`RestrictSUIDSGID`, `RestrictNamespaces` and an empty `CapabilityBoundingSet`
(`fleet_units.HARDENING`). `read_write_paths:` lists what the job may write under
`ProtectSystem=strict`; `hardening_opt_out: [Directive, ...]` drops named directives for one
unit, and shows up in review as exactly that. `success_exit_status: [N, ...]` (1 to 255) renders
`SuccessExitStatus=`: for a job whose non-zero exit means "ran, and found something" that it
reports itself, never for an exit that means it could not run.

### Every role timer reports its runs

A role (or profile) that ships its own `U.timer` + `U.service` makes the status hub's Schedule
page show the timer's last run, and whether it failed or is overdue, through one shared
convention: a **last-run record** per job per host
([`schemas/status/last_run.schema.json`](../schemas/status/last_run.schema.json), read by the
hub's `job-last-run` mapping, [docs/status.md](status.md#scheduled-jobs-last-run-records-job-last-run-registry-26)).

* The role's configuration includes role **`last_run`**, which installs the writer
  `/usr/local/libexec/homelabnext/hnx-last-run` (catalogued as `last-run-writer`) and the record
  directory (mode 0750, group `last_run_group`), before it writes its units:

  ```yaml
  - name: Install the shared last-run writer and the record directory (role last_run)
    ansible.builtin.include_role:
      name: last_run
    vars:
      last_run_dir: "{{ lynis_last_run_dir }}"       # default /var/lib/homelabnext/last-run
      last_run_group: "{{ lynis_last_run_group }}"   # default root: who may read the records
      last_run_writer: "{{ lynis_last_run_writer }}" # vars/main.yml, fixed
  ```

* Its service runs the writer on start and on stop, with the timer's own job id, `%n`, the
  timer's `OnCalendar=` value as written there and its `RandomizedDelaySec=` in seconds:

  ```ini
  ExecStartPre=-/usr/local/libexec/homelabnext/hnx-last-run start --dir {{ lynis_last_run_dir }} --group {{ lynis_last_run_group }} --job timer:lynis/scan --unit %n --calendar "{{ lynis_schedule }}" --delay 900
  ExecStopPost=-/usr/local/libexec/homelabnext/hnx-last-run finish ...the same arguments
  ```

  `ExecStopPost=` runs after a success, a failure, a timeout or a kill alike and gets systemd's
  verdict (`SERVICE_RESULT`, `EXIT_CODE`, `EXIT_STATUS`), so a failed run is recorded as failed;
  the `-` prefix means a writer problem never changes the job's own result. The record is written
  atomically, mode 0640, group `<role>_last_run_group`, at `<dir>/<job id>.json` (`:` and `/` as
  `-`). It carries the schedule the host actually runs, so lateness is judged without the
  repository.

* It says whether the job **ran**. What a scanner found stays with the role's health hook (the
  scan scripts still write their own `last-run` exit status beside their report).

A job that changes its id passes the old one as `--replaces <job>`: the old record is removed by the
unit that wrote it once the new one exists, so the job is never missing and nothing stale stays.
`compose_app`'s dumps do this: each application's job is `timer:compose_app/export-<application>`.

Enforced: `homelabnext.status.maps.schedule.record_problems` lists every role or profile timer
whose service lacks either line, names another job, calendar or delay, or whose role does not
include `last_run`; the Schedule page shows those as problems and
`tests/roles/test_last_run.py::test_every_role_timer_writes_a_last_run_record` fails on any.
`hnx scripts reality` reads `ExecStartPre=` and `ExecStopPost=` beside `ExecStart=`, so the
writer's header must name every timer that runs it. A fleet unit (`fleet_units`) is not a role
timer and is not covered yet: its job id is `fleet-unit:<name>`, and the writer accepts it.

**A first run at install.** An installed unit is proof of nothing until it has run. A role whose
oneshot service is safe to run at any time (it reads and reports; it does not reboot, restart,
send or delete) declares `<role>_run_on_install` and, after it reloaded systemd, includes role
**`unit_first_run`** with the service, that switch and whether this run wrote the unit anew. The
service is then started once and waited for, and the install fails when it ends outside its
`SuccessExitStatus`; a service still failed from an earlier run is started again. A role that
declares nothing is left to its timer.

## 9. Scaffolds

`hnx new role|schema|capability|detection <name> [--dest DIR]` writes a minimal
artefact whose own checker passes (role: `role_lint`; schema: valid schema, one
example accepted, negatives rejected; capability: contract, fake and a conformance
test that the fake passes; detection: rule plus must-fire and must-not-fire fixtures).

## 10. SERVER-only

Running `--check --diff` of every role against a staging host (non-empty diff is a
red invariant) needs the server and is not implemented here; the roles are proven
by argument validation, strict-undefined rendering, hook execution on localhost
and `docker compose config`.
