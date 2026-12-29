

https://github.com/user-attachments/assets/3244cfe9-c1af-4700-858c-176293fc973c

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `media`: the media provider

A provider module ([module manifest](../../docs/modules.md), draft, ADR-0027 accepted 2026-12-08) that fills
the `media` slot with [Jellyfin](https://jellyfin.org), a self-hosted media server. It is a
**service, not a machine**: the guest is the site's guest file and the site's selection places the
module's one host role (`server`) on it. Nothing here names a real host, address, VM id or the
library's real source; those live in the private overlay.

| | |
|---|---|
| Slot | `media` (provisional: no contract or suite yet), stateful, object-tree export |
| Product | Jellyfin 12.4, `docker.io/jellyfin/jellyfin:12.4` pinned by its multi-arch index digest |
| Host role | `server`: kind `vm`, baseline `base`, footprint 4 vCPU, 12 GB, 40 GB |
| Role | `media` (role interface v1), a wrapper of the core `compose_app` |
| Secrets | `secret:media/api-token` (an administrator's API key), read only by `health` when `media_health_min_libraries` is above 0; the accounts are the server's own |
| Egress | `internet` (metadata and artwork lookups, plugin catalogue); grant it in the overlay |
| Public route | the row declares `public_hostname` (the site's value) and `auth: own`; the edge adds **no** forward-auth |

## Decisions that matter

- **The version follows the data, never below it.** A newer server changes the database and
  Jellyfin does not support going back: the changes stay. An older server may start on it (12.1
  did on 12.4's data in a small trial) or may not: on 2026-11-17 a config from a 12.1 server
  imported into 10.11.11 failed to start ("no such column: b.ExtraIds", "An error occurred
  starting the application") while `/health` still said Healthy. So a newer server first starts
  only after a checked copy of the config, and the role refuses a pin older than the version that
  runs. The way back is the old pin plus that copy ([Upgrading](#upgrading)).
  `known-migrations.json` lists every migration id of every release up to the pinned version
  (generated from the product's source: `python3 tools/migrate/jellyfin.py known-migrations --repo
  CLONE --version 12.4 --out modules/media/known-migrations.json`); the importer refuses a source
  with any other, and a test holds the file to the pin. **Bumping the pin means regenerating it in
  the same change.**

- **`auth: own`, no SSO.** TV apps (Fire TV cubes) cannot do a browser sign-in. They use the
  account's password or **Quick Connect**, which the role keeps on: it seeds `config/system.xml`
  with `QuickConnectAvailable` on a fresh install (never over an existing file), and `health`
  fails when `GET /QuickConnect/Enabled` is not `true`.
- **The library is read-only and the site's.** `media_library_path` (default `/srv/media`) is bind
  mounted read-only at the same path inside the container. The role proves the library is really
  there before the container starts and again in `health` and `readiness`: the path must be a mount
  point (`mountpoint -q`) **or** hold the marker file `media_library_marker` (default
  `.hnx-media-library`), which the operator places on the library itself. An unmounted mount point
  is an existing, empty directory, so "is a directory" is not enough: the server would start on it
  and remove every item on its next scan. Emptying or unmounting the library turns health red. The
  real source (a mount on the guest) is the overlay's. Also turn off, in each library's options,
  the removal of missing items; the importer does not change library options. The backup manifest
  names the data root only.
- **CPU transcoding.** `media_hwaccel` is `none`, the only value accepted: no GPU dependency.
  Hardware transcoding later needs `compose_app` to pass devices through as well.
- **Transcoding in RAM.** The server's transcode directory is a RAM-backed tmpfs, mounted at
  `/transcode` (compose long syntax `type: tmpfs`, size in bytes, mode 1777) and named by the role
  in `config/encoding.xml` as `TranscodingTempPath`, so a transcode writes memory instead of the
  guest's disk. The role also turns on `EnableThrottling` (the encoder pauses once it is 60 s ahead
  of the player; `media_transcode_throttling: false` turns that off) and `EnableSegmentDeletion`
  (segments more than 300 s behind are removed), so with the pausing one long stream holds about six minutes of output, not the whole file: at a heavy 20 Mbps that is
  roughly 1 GiB per stream. `media_transcode_tmpfs_size` (bytes, default 8 GiB = `8589934592`; `0`
  turns it off and the server transcodes into the cache volume as before; otherwise 1 GiB to 1 TiB)
  sets the size. The file is edited in place (an element at a time, an existing server's settings kept)
  and refused, untouched, when it is not well-formed or has no closing `</EncodingOptions>`; the server reads it when the container starts; a change of the size recreates the container, so
  the two always move together. After a `restore` run `install` again so the settings follow it.
  Turning it off clears only a `TranscodingTempPath` that names `/transcode`.
  - **No pausing.** If playback stops where the paused encoder should resume, set
    `media_transcode_throttling: false` and give the encoder room for whole films: a tmpfs larger than
    the largest film (for several viewers, their films together), or `media_transcode_tmpfs_size: 0`
    and the disk. A change of the value restarts the server.
    An app that is cut off leaves its converted film in the tmpfs, because the server's own timers leave a finished conversion alone.
    A timer (`hnx-media-leftover-streams`, every 5 minutes) removes it once nothing has had it open or read or written it for `media_transcode_leftover_minutes` (default 60, 10 to 1440, `0` off), or for 5 minutes, oldest first, while less than a quarter of the tmpfs is free. A film paused for longer than that goes on all the same: the server converts it again from that point.
  - **RAM sizing rule.** tmpfs pages are charged to the container's memory cgroup (and so to the
    module's slice and the guest's RAM): `media_mem_limit` must be at least the tmpfs size plus 256 MiB
    (`/tmp`) plus 2 GiB for the server and the encoder (validation refuses less; default `12g` for the
    default 8 GiB), and the guest needs that much memory free of everything else on it (the footprint
    is 12 GB, equal to the default limit). Pages are used only as they are written, but a tmpfs that fills fails the writer: playback
    stops with a transcode error, the host is not harmed. The default 8 GiB tmpfs under the 12g limit leaves
    about 3.75 GiB (12 GiB minus 8 GiB minus 256 MiB) for Jellyfin itself, which is enough but not generous:
    sites with tight RAM lower `media_transcode_tmpfs_size` (the lab will use 4 GiB, with a smaller limit if it wants). Size it for the concurrent transcodes you
    expect (about 1 GiB each at 20 Mbps, less at typical bitrates), not for the library.
- **New files: the realtime monitor.** By default the server finds new files at its 12-hourly scan,
  unless a library's options say to watch its folders. `media_realtime_monitor` is `"keep"`
  (default: the role touches nothing), `"on"` or `"off"` (quote it: a bare `on` is a YAML boolean
  and is refused). `on` or `off` sets `EnableRealtimeMonitor` in
  `config/root/default/<library>/options.xml` of every library with a media folder (the built-in
  Collections library has none and is left alone); a link, or a file that is not well-formed
  `LibraryOptions`, refuses the run before anything is stopped or written. **A changed setting
  restarts the server once, which interrupts whoever is watching:** the role stops it, writes the
  files, and starts it with the rest of the converge. A step that fails in between starts it
  again (one that was not running before stays stopped); after a run that is cut off, the next
  run starts it. An unchanged run stops nothing. With `media_start` false the
  libraries are not touched. A library added later is set on the next run. The limit: watching sees only changes made through this guest's own
  kernel; files written from another machine into a network share still wait for the scan.
- **New files: the check.** `media_health_new_files_hours` (default `0`, off; at most 99) installs
  `hnx-media-new-files`, an hourly timer, and makes `health` run it too. Every video file of the video
  libraries under `media_library_path` that has been in place for that many hours must be in the
  server's database (`data/jellyfin.db`, read-only; no API key). "In place since" is the newest inode
  change time of the file and of the folders between the library folder and it, so a moved-in file or
  folder counts from its arrival (a change inside a folder restarts the wait for what is below it).
  Left out, after the server's 12.4 ignore rules: hidden files and folders, extras, samples and
  trailers (numbered ones too), later parts of a stacked video whose first part is beside it (not in a
  shows library),
  disc folders (`BDMV`, `VIDEO_TS`), folders of unfinished downloads (`incomplete`, `intermediate`,
  `_UNPACK_*`), links and empty files; in doubt a file is left out. An empty `.ignore` file leaves its
  folder out; one with patterns is not interpreted and the files are judged as usual; one at or above a
  library folder is "could not measure". The timer writes `hnx_media_new_files_checked`, `_missing`,
  `_oldest_hours` and `_timestamp_seconds` to `media_textfile_dir/media_new_files.prom` (owner
  `media_textfile_owner`, mode 0600). When it cannot measure it writes nothing and fails, saying why in
  the journal. The module ships no alert rule: the site alerts on `_missing` above 0 and on an old
  timestamp. Nothing names a title. `0` removes the timer, the script and the metrics, as the remove
  playbook does.
- **Read-only root.** The container runs with `read_only: true`: the server writes only `/config`,
  `/cache`, a 256 MiB tmpfs `/tmp` (the .NET runtime's pipes and sockets) and the transcode directory.
  Checked against the pinned image with the same flags (`--read-only --cap-drop ALL`, user 61010, no
  new privileges, tmpfs `/tmp` and `/transcode`): the server starts healthy and serves `/health`, and
  `/tmp`, `/transcode`, `/config` and `/cache` are the only writable paths.
  The library is mounted at its own path, so it cannot lie under `/tmp` or `/transcode` (the tmpfs
  mounts would overlap; `compose_app` refuses it).
- **Identity.** The server id is `data/device.txt` in the data directory. A client remembers a
  server by it and by its device tokens: a new id, or a lost device row, and a Fire Cube treats
  the server as a stranger and drops its login. Set `media_expected_server_id` and `health`
  fails if the answering server is any other.

## Migration: `tools/migrate/jellyfin.py`

`python3 tools/migrate/jellyfin.py import SRC DST --map /old=/new` copies an existing config/data
directory (a restored backup, a snapshot of the old guest's volume) into a new one, stopped, and
keeps what clients need: the server id, the server name and settings, users, **devices and their
tokens**, watch state and metadata. It changes only:

- library paths, old prefix to new, in one pass (longest prefix wins, a rewritten path is never
  rewritten again; a root prefix is refused), in text columns and in blobs that are UTF-8 JSON, through
  SQL one value at a time with a path boundary, never a byte substitution (which corrupts SQLite's
  record length prefixes); a blob that holds an old path but is not JSON (a binary format) makes the
  import fail, naming it. Library definitions (`root/`, `config/*.xml`) are rewritten too, CRLF kept;
- `HardwareAccelerationType` to `none` in `config/encoding.xml` (the old host's GPU settings must
  not follow it; `--no-accel-reset` keeps them), the same intent as the role's `media_hwaccel: none`;
- `MetadataPath`, `CachePath`, `TranscodingTempPath`, `EncoderAppPath` when they name a path the
  container does not have (blanked: the server then uses its defaults), reported; every other
  absolute path left in `config/*.xml` is listed as `host_paths` (`--strict` fails on them);
- Quick Connect on.

**Nothing is deleted.** The new tree is built in `DST.partial` and renamed into place only after
it verified; an existing empty `DST` is replaced, an existing data root (`data/device.txt`) only
with `--replace`, and is then renamed to `DST.before-import`, or, when an earlier import took
that name, to the first free `DST.before-import.N` (N from 2; a name taken in any form, a dangling
link included, is skipped; when `.before-import` to `.99` are all taken it refuses before copying). The target must differ from and not
nest with the source, be at least three components deep, not a mount point, not around a mapped
library root, and (with `--data-root`) inside the module's data root. A failed import leaves the
previous `DST` untouched and the partial tree for inspection.

**It refuses a downgrade first.** Before anything is created, both `counts` and `import` read the
source's `__EFMigrationsHistory` and refuse a source holding a migration the pinned version does
not know, or one a newer server version recorded, naming each (`counts`/`import --known FILE`
judge against another list; `--source-version V`, the old image's tag when known, is refused when
newer than the pin). A source with no history is refused too. A refused source means: pin the
module to the source's version or newer, regenerate the list, import again.

It refuses to call anything verified on a source it did not understand (no users and devices tables,
or no users without `--allow-empty`), then reads both sides: the counts of users, devices,
libraries, items and watch-state rows, the device tokens and the server id (byte-identical) must
match, and no old prefix may remain. It warns about item paths under the new library roots that do
not exist on this host, and lists the symlinks it did not carry. `counts DIR` prints the server id and
the same counts (and the history it read), read-only, for the freeze-time comparison. The server
writes `data/device.txt` with a UTF-8 byte order mark: the file is carried byte for byte, and the
id is printed and compared without the mark (so is the restore hook's). Both schema generations are read (the
single database of 10.11 and later and the earlier `library.db` layout); a database from an older server is
migrated by the server itself on first start, so upgrade only after the import and an export. The
fixtures here are synthetic: run it against a copy of the real old `library.db` before the
rehearsal counts as proof.

Then restore it into the data root (`config/`, owned by the container's uid) and start the role with
`media_expected_server_id` set to the source's id and `media_health_min_libraries` to its
`libraries` count (with `secret:media/api-token` holding an administrator's key; an imported config
keeps the old server's API keys).

## Hooks

| Hook | What it checks or does |
|---|---|
| `readiness` (also the module's preflight) | `docker_engine` readiness and valid inputs |
| `health` | the library still mounted or marked; every container of the spec running and healthy; the container's log since it last started holds none of `media_startup_failure_patterns` (a failed start, "no such column"; an unreadable or empty log fails too); `GET /health` is `Healthy`; `GET /System/Info/Public` answers with a server id (the expected one when set) and, when `media_expected_server_id` or `media_health_min_libraries` is set, `StartupWizardCompleted` true (the startup page of a server still starting, or failed, says false); Quick Connect enabled; with `media_health_min_libraries` above 0, `GET /Library/VirtualFolders` as `secret:media/api-token` lists at least that many libraries; with `media_health_new_files_hours` above 0, the server's database lists every video file of the video libraries that has been in place for that many hours |
| `export` | the server stopped briefly, `export/media-config.tar.gz` (config without cache, logs, transcodes) and `export/listing.jsonl` (size, sha256), the server started again whatever happened |
| `backup` | the manifest naming the data root (not the library, not the cache) |
| `restore` | checks the archive against its listing and refuses a member that leaves the directory, a link or special file, or an archive with no `data/device.txt`; extracts beside the config and checks it (no link; the expected server id when set) while the server still runs; only then stops it, moves the live config aside (`config.before-restore`) and the verified one in, and starts it. A failure leaves it stopped, saying so |
| `upgrade` | refuses a target not pinned by tag and digest, from another repository, or older than the version that runs, then records the bump |

`health` calls `/System/Info/Public` (anonymous); `/System/Info` itself needs a signed-in user. The
library list needs an administrator: health sends the API key as `Authorization: MediaBrowser
Token="..."` (since 12.0 the legacy `X-Emby-Token` header and `api_key` parameter are off by
default) and only when a minimum is set. The settings the role writes (`system.xml`
`QuickConnectAvailable`; `encoding.xml` `TranscodingTempPath`, `EnableThrottling`,
`ThrottleDelaySeconds`, `EnableSegmentDeletion`, `SegmentKeepSeconds`,
`HardwareAccelerationType`), the files' names and roots, `/health`, `/System/Info/Public` and
`/QuickConnect/Enabled` were checked against the 12.4 source; the 12.4 image still sets
`HEALTHCHECK_URL` and `JELLYFIN_LOG_DIR=/config/log`. The role does not touch `network.xml`.

## Upgrading

Change the pin (or take the new default) and run `install`, or run `playbooks/upgrade.yml`. What
the role does by itself when the pin differs from the image in the rendered compose file (an older version is refused):

- refuses a config that holds a link, a special file or two hard links of one file, or a database
  without `data/device.txt` (restore would not take such a copy);
- pulls the new image if the host does not have it. A pull that fails changes nothing;
- checks that `<data root>/export` has room for the uncompressed config;
- stops the server. **It stays down while the copy is made and checked**, then the new one starts
  and migrates its database;
- writes `export/before-<new>-from-<old>/` (the config without cache, logs and transcodes, plus
  `listing.jsonl`) and compares it with the directory. An earlier copy is never overwritten: the
  next one gets `.2`, `.3` and so on;
- on any failure starts the old server again, if it was running, and fails the run.

A folder with that name is always a checked copy: it is made as `export/before.partial` and renamed.
A run that was cut off leaves `before.partial`; the next one stops and asks you to remove it.

It does the same, as `from-unknown`, when there is a database but no compose file (a restored or
imported config). "Newer" is any other image reference, so a moved digest under the same tag takes a
copy too. With `media_start` false the server is still stopped for the copy, and **such a run leaves
it stopped**. `--check` takes no copy; it still refuses an older pin and what the copy would refuse.

A step that fails after the copy says whether the server runs and where the copy is. It starts the
old server again when the compose file still names it. Fix the cause and run again.

**Going back** loses what was watched and changed since the copy. It is the one way back, also when
you are not sure that the new server ever started.

1. On the guest, stop and remove the container, then move the compose file away (a reboot can then
   not start the new image):

   ```sh
   sudo docker compose -f /opt/compose/media/docker-compose.yml down
   sudo mv /opt/compose/media/docker-compose.yml /opt/compose/media/docker-compose.yml.newer
   ```

2. Set the old pin (`media_image`) in the site's variables.
3. Run the `restore` hook with the copy, starting nothing:

   ```sh
   cat > media-restore.yml <<'EOF'
   - hosts: mod_media_server
     become: true
     tasks:
       - ansible.builtin.include_role: {name: media, tasks_from: restore}
   EOF
   ANSIBLE_ROLES_PATH=modules/media/roles ansible-playbook -i <inventory with --selection> media-restore.yml \
       -e media_restore_source=/var/lib/hnx-modules/media/export/before-<new>-from-<old> \
       -e media_start=false
   ```

4. Run `install`. It copies the restored config (`from-unknown`) and starts the old server:

   ```sh
   ansible-playbook -i <inventory with --selection> modules/media/playbooks/install.yml
   ```

The paths are the defaults of `media_dir` and `media_data_root`.

By hand, at the site: keep disk space free for the copy, set the registry row's `version` to the new
one, and delete old copies when they are no longer wanted.

## Using it in a site

The overlay adds: the selection (`slots.media` provider `media`, an instance named anything but `media` (the module id is a core-name clash), e.g. `media-server`, placement `server`), the
guest (resources and the library mount at `media_library_path`), the registry row exactly as bound
(plus at most `standing`, `backup_job`, `scope`; its `public_hostname` is the site's), the grants
(`egress.media.server: [internet]`, `public_routes`), group variables (`media_library_path`,
`media_mem_limit` and `media_transcode_tmpfs_size` when the guest's RAM differs from the 12 GB default, `media_gid` of the mount's group, `media_published_url`, `media_expected_server_id` and `media_health_min_libraries` at a cutover), the secret `secret:media/api-token` when a minimum is set, the registry's `version` (12.4)
and the firewall: the edge and the TV clients' zone to the port.
