

https://github.com/user-attachments/assets/db6ea410-4024-405e-b95d-9f554a84ed1f

# media-automation

The media automation stack that ran beside the media server on the old media host, as **one module,
one compose project** in the module's cgroup slice: the library managers (TV, films, music), the
indexer manager with its challenge solver, the torrent and usenet clients, the request app, the
transcode node, and the VPN client every download client routes through.

| app | role | port (published on the guest's own address) |
|---|---|---|
| Sonarr | TV library manager | 8989 |
| Radarr | film library manager | 7878 |
| Lidarr | music library manager | 8686 |
| Prowlarr | indexer manager, feeds the three above | 9696 |
| FlareSolverr | challenge solver for Prowlarr | none (compose network only) |
| qBittorrent | torrent client | 8080 (published **on the VPN container**) |
| NZBGet | usenet client | 6789 (published **on the VPN container**, on `media_automation_ui_bind`: loopback) |
| Seerr (the successor of Jellyseerr) | requests; **the registry row's front door** | 5055 |
| Tdarr | transcode server and an internal node (CPU) | 8265, on `media_automation_ui_bind` (loopback); the node port is published nowhere |
| gluetun | the VPN client (WireGuard) | none of its own |

Slot `media-automation` (provisional: no contract yet), role `role:media_automation`, host role
`server` (6 CPU, 12 GiB, 60 GB: Tdarr transcodes and the managers' databases are the load). Every web
interface but Seerr's is **internal only**. The request app's row declares `public_hostname` (the site's value; `auth: idp`: a fresh
Seerr's first-run setup makes whoever signs in first its administrator, so the edge puts its forward-auth in
front and lets in only the groups of `roles`) and is public only where the overlay grants
`public_routes` for it; without the grant it is internal. Every interface has its own login (the migration carries the old accounts).

## Own image with a newer Chromium

The newest FlareSolverr release (v3.5.2) keeps the packages of its build day, among them a Chromium older
than the fixes for CVE-2026-87491 and CVE-2026-125350. `image/Dockerfile` builds the same upstream image
(same reference and digest) with every installed Debian package and `certifi` upgraded, and moves the new
driver to where the application reads it. Selenium's download helper, which the application never asks, is
removed. It also adds one line to the application, so the browser starts
on `about:blank`: chromedriver attaching to Chromium 156 on its new tab page gets no answer and
FlareSolverr does not start. Using it is optional: with the upstream pin the role works as before.

**Build** (a checkout of this repository, on a machine with the network and the containerd image store):

```bash
t=localhost/hnx-flaresolverr:v3.5.2-chromium156.0.8078.159
docker build --no-cache --provenance=false --sbom=false -t $t modules/media-automation/image
docker run --rm --network none --entrypoint chromium $t --version
docker image inspect --format '{{.Id}}' $t      # sha256:<digest>, the pin
docker save -o hnx-flaresolverr.tar $t
sha256sum hnx-flaresolverr.tar
```

The build stops if a package is held or left behind, Chromium ends up older than `ARG CHROMIUM_VERSION`,
browser and driver differ in version, another Python distribution changes, or `pip check` reports a new
conflict. `--no-cache` matters: a cached layer keeps the earlier packages. The tag names the Chromium that
`--version` prints; when that is newer than above, use it in the tag and the pin. Nothing rebuilds the
image by itself. A rebuild has another digest: save it under a new archive name (add the date) and keep
the old one.

**Pin** (copy the archive to the guest first), then converge with `install.yml`:

```yaml
media_automation_flaresolverr_image: localhost/hnx-flaresolverr:v3.5.2-chromium156.0.8078.159@sha256:<digest>
media_automation_flaresolverr_image_archive: /var/lib/hnx-images/hnx-flaresolverr.tar
media_automation_flaresolverr_image_archive_sha256: <sha256>
```

The role takes the `<version>-chromium<version>` tag only from
`media_automation_flaresolverr_build_repositories`, and loads the archive only when the daemon lacks the
pinned digest. The `upgrade` hook does not move between the upstream repository and this one: change the
variables and converge. **Go back:** pin the upstream reference again and converge; that brings the old
Chromium's holes back with it.

## The VPN is the only way out for the download clients

`qbittorrent` and `nzbget` have `network_mode: service:gluetun` (compose_app now accepts exactly that
form, nothing else) and **publish no ports of their own**; their two web interfaces are published on the
VPN container. They have no network of their own, so with the tunnel down they have no route at all:
they **fail closed**, which is the kill-switch (not an advisory setting). `depends_on` makes them wait
for the tunnel's own health check. The role's `health` hook proves it on the live containers (`docker
inspect`: the network mode is `container:<the VPN container>` and there are no port bindings), and the
tests prove the render. gluetun's own firewall admits answers to `media_automation_vpn_outbound_subnets`
only (the lab subnets the web interfaces are reached from) and, if the account has one, the provider's
forwarded port (`media_automation_vpn_input_ports`, which must equal the torrent client's listen port).

The other apps (managers, indexer manager, requests, transcode) use the compose network and the
guest's normal egress; only the two download clients are behind the tunnel. The apps reach the
download clients by the compose service name `gluetun` (LL-023: never an IP: the migration refuses to
leave one).

## The library

`media_automation_library_path` (default `/srv/media`; on the guest, a virtiofs share of the host's ZFS
dataset) is mounted **writable at the same path** into the three managers, the two download clients
and Tdarr: the managers import into it and the download clients write under its `downloads/`
directory (`media_automation_downloads_subdir`, beside `movies/ shows/ music/ books/ audiobooks/
workouts/`), on **one filesystem** so an import is a hardlink and not a copy. Before the containers
start the role proves the library is really there (a mount point, or the marker file
`media_automation_library_marker`, default `.hnx-media-library`, which the operator places on the
library itself): an unmounted directory would otherwise be filled by the downloaders on the guest's own
disk and every title marked missing. The role creates the missing `downloads/` subdirectories only; it
never chowns anything that exists (see "The ownership decision").
The `health` hook makes one hardlink inside `downloads/` as the apps' user (the one cheap live test that
separates "imports fail" from "the mount is wrong": LL-140) and removes it.

## Secrets (`secret:` references: the deploy resolves them from the secret store)

| reference | what it is | how to get it |
|---|---|---|
| `secret:media-automation/vpn-wireguard-private-key` | WireGuard private key of the VPN account (44 characters, base64) | the provider's WireGuard configuration generator (`PrivateKey`, in `[Interface]`); copy from the old stack's vault value |
| `secret:media-automation/vpn-wireguard-preshared-key` | the preshared key the provider mandates (44 characters) | the same configuration (`PresharedKey`, in `[Peer]`) |
| `secret:media-automation/vpn-wireguard-addresses` | the interface address(es) assigned to the key (CIDR, comma separated) | the same configuration (`Address`) |
| `secret:media-automation/qbittorrent-password` | the torrent client web password the helper timers log in with | the value the old stack's apps hold for their download client (their download client entry), set in the client's web interface if it must change |

An unset or malformed reference stops the role **before anything is rendered**, naming the reference
(never a value). The values reach only gluetun's `secrets/gluetun.env` (0600) and the helpers'
`helpers/helper.env` (0600). Not secrets: the VPN server hostnames
(`media_automation_vpn_server_hostnames`, empty lets the client pick from the provider's pool), the
provider (`media_automation_vpn_provider`, default `airvpn`).

The **apps' own API keys, the indexers' keys, the download-client entries and the web accounts are not
module secrets**: they live in each app's database and `config.xml`, and the migration tool carries
them host to host (never through git or a command line). The helper scripts read each manager's key
from its `config.xml` at run time.

## The ownership decision (the overlay makes it once; the role does not chown the library)

The old library files are owned by uid/gid **101000** (an unprivileged-container shift) and are
world-readable. `media_automation_uid` / `media_automation_gid` default to 101000 so the apps keep
writing the files they already own, and the host's virtiofs share keeps the owner. The overlay must
decide and record, once, one of:

1. **Keep 101000** (the default): leave the dataset's ownership as it is. The media server (a different
   module, uid 61010 by default) reads the library through the files' world-readable mode; nothing to do.
2. **Re-own the dataset** to a lab uid, one `chown -R` on the host dataset at cutover (operator, not the
   role), then set `media_automation_uid`/`_gid` to match.

Either way the new `config/<app>` directories are created for the configured ids, and the request app runs
as its image's own `1000:1000` (`media_automation_seerr_uid`/`_gid`), the one exception.

## Fail-closed, and what a restart of the VPN client does

A restart or recreate of gluetun keeps its container id but builds a **new network namespace**; the two
download clients keep the old one, which has no interface and no route. That is fail-closed (no traffic
can leak), but they stay dead, and their own health checks (inside the stale namespace) stay green. The
`health` hook therefore compares each client's network namespace with the VPN client's current one
(`readlink /proc/self/ns/net` in each) and fails naming the stale client; the web-interface probe catches
it too. Recovery is the `recover` hook (`tasks_from: recover`): it recreates only the clients that are out
of step (`up -d --force-recreate --no-deps`); they start again only behind gluetun's health check
(`depends_on` service_healthy), so the kill-switch holds throughout. A tunnel rebuilt inside the running VPN
client leaves the namespaces equal; for that the hook makes the comparison of `tunnel-check` (below). Run it after any restart of the VPN
client (the status hub's `health` probe is the trigger; a timer for it is not shipped). The containers
restart with `unless-stopped`: a crash restarts the VPN client first, the clients follow only by recovery.
The module does not touch gluetun's DNS or IPv6 defaults (no sysctl, no `DOT` setting).

## Helper scripts: systemd timers on the guest (not StackStorm)

The old stack's three helper scripts are carried as module files (`roles/media_automation/files/`) and
run by systemd timers on the guest, as the apps' user, fully hardened (an empty
`CapabilityBoundingSet`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateDevices`,
`PrivateTmp`, kernel and cgroup protections, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`,
`RestrictNamespaces`, `LockPersonality`, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service`,
`UMask=0077`). Write access is per unit: the cleanup may write **only `downloads/` and its state** (the
library is read-only for it), the rename helper the library, the stalled-torrent repair only its state.
The cleanup also refuses to run when its completed root is a symlink or lies outside `downloads/`, never
follows a link while walking, and removes only plain files whose real parent is inside `downloads/` (the
apps' uid can plant a link there, so the unit's mount confinement and the script's checks are both
required). The seccomp filter and `MemoryDenyWriteExecute` could not be exercised without systemd in CI:
the first deploy confirms the three units run (`systemctl start` each once).

| unit | what | when |
|---|---|---|
| `cleanup-downloads` | removes completed downloads that are already hardlinked into the library and no longer loaded in the torrent client (and the filename blacklist, orphaned partfiles, empty directories); fails closed when the client cannot be asked | daily 04:30 |
| `stalled-repair` | removes and re-searches a torrent with no progress for `media_automation_helper_stall_hours` (24), then clears queue items that can never be imported (below) | hourly (at :17 UTC) |
| `rename-cleanup` | renames release-style file names to the managers' own naming, then rescans | daily 05:30 |
| `qbittorrent-ban-reset` | restarts only the torrent client's container so its in-memory banned-peers list is cleared (left alone it grows until every download stalls at "downloading metadata"); skips, exit 0, unless the VPN container is healthy; runs as root for the docker command line | daily 12:00 UTC (05:00 Pacific in winter) |
| `tunnel-check` | restarts only the torrent client's container after the VPN container rebuilt its tunnel without restarting (the client stays on the old interface and every download stalls with no connections): the number of `tun0` is compared with the one noted at the client's last restart and must be the same at two reads 60 s apart; only while the VPN container is healthy; the `recover` hook makes the same comparison; on when `qbittorrent-ban-reset` is, `media_automation_helper_tunnel_check_enabled: false` removes it | hourly (at :42 UTC) |
| `gap-search` | off by default: searches for recently aired episodes that are still missing (below) | daily 03:40 |

Why timers and not StackStorm actions: two of the three work on the library's inodes and file names
(a hardlink index, `os.rename`), which only a host that has the library mounted can do, and the third needs
the torrent client's address that only the guest's network reaches; all three are idempotent and a rule that
runs them from StackStorm would only add a hop (and the new StackStorm's rules ship disabled). They can
move later as actions without changing the scripts. Each helper has a switch
(`media_automation_helper_*_enabled`). The scripts read the managers' keys from `config.xml`; the torrent
client login comes from `helpers/helper.env`. The stalled-torrent repair reports to the journal only: there is no notification endpoint and no `.150`
path. The scripts are root-owned code in `/usr/local/libexec/homelabnext/` (`hnx-media-cleanup-downloads`,
`hnx-media-stalled-repair`, `hnx-media-rename-cleanup`, `hnx-media-qbittorrent-ban-reset`) that the apps' user cannot change. (The rename script can also nudge the media server's library scan when
`MEDIA_SERVER_URL` and `MEDIA_SERVER_ACCESS_KEY` are put in `helpers/helper.env` by hand; the role does not
wire it, as the key is the media server's.)

### Missed episodes

The TV library manager takes a release only when it passes by in the feed, so what passed while it was down
stays missing. `media_automation_helper_gap_search_enabled: true` installs `hnx-media-gap-search`, TV only.
Each night it reads the monitored missing episodes and takes those that aired between
`..._gap_search_days` (60) and `..._gap_search_grace_hours` (24) ago, are not in the download queue and were
not searched in the last `..._gap_search_again_days` (3). It starts one search for the newest
`..._gap_search_max` (20). It removes, blocklists and changes nothing. While another search is queued or
running it starts none. `..._gap_search_dry_run: true` only logs the number.

Metrics go to `media_gap_search.prom` in `media_automation_textfile_dir` (owner
`media_automation_textfile_owner`): `hnx_media_gap_search_measured`, `_checked` (missing episodes read),
`_missing` (in the window), `_searched`, `_long_missing` (in the window and aired more than
`..._gap_search_report_days` (7) ago) and `_timestamp_seconds`. An unreachable app, a bad answer or a
cut-off list exits 2, starts nothing and writes `measured 0` with no counts. With
`..._gap_search_name_episodes: true` (default `false`: what people watch is private) up to 20 long-missing
episodes are named in `_episode{episode="<show> SxxEyy"}`.

The search runs as the apps' user and can write only its own runtime directory. The textfile folder is
shared, so one step after it runs as root, accepts only lines in the script's own forms and puts them there.
Switching it off removes the unit, timer, script, metrics file and last-run record. Like the other helpers,
it is not removed by the module's remove playbook.

### Queue items that can never be imported

The same run reads the queues of the three managers. It acts only on an item that is completed, waiting to
import, inside `downloads/qbittorrent/completed`, on a mounted library:

| what is found | what happens |
|---|---|
| only a sample or readme video that the manager calls a sample, or only junk (`.exe`, `.nfo`, images) | removed and blocklisted |
| the folder does not exist | removed, not blocklisted |
| the client skipped wanted files (its excluded file names) | reported: a new grab would be skipped too |
| anything else (another video or audio file, an archive, a link, "not an upgrade", ...) | reported |

No removal searches again at once. At most `media_automation_helper_queue_max_removals` (10) per run;
`media_automation_helper_stalled_dry_run: true` makes the whole helper only log. One log line per item.
It also logs one `LOW DOWNLOAD CAP` line when five or more downloads are active under a total limit
below 2 MiB/s.

## Torrent client settings

`media_automation_qbittorrent_settings` keeps speed and queue keys in the `[BitTorrent]` section of
`qBittorrent.conf`; a key that is not named is not touched, and `{}` (the default) touches nothing.

```yaml
media_automation_qbittorrent_settings:
  download_limit_kib: 0            # 0: no limit
  upload_limit_kib: 50
  queueing_enabled: false
  max_active_downloads: -1         # -1: no limit
  max_active_torrents: -1
  max_active_uploads: -1
  alternative_speed_limit_enabled: false
```

The client rewrites the file when it exits, so a difference stops the client, edits the file and starts it.
With no difference nothing restarts. A client that has never run has no file yet: deploy once more.

A changed excluded-file-name list does not un-skip files of torrents already added: set their file
priority back to normal (API `torrents/filePrio`), otherwise they sit at 0% and the queue item is only
reported.

## Lessons encoded

* **LL-023** the download clients are addressed by the compose service name `gluetun`, never an IP; the migration
  reports (and with `--strict` refuses) any host written as an address.
* **LL-009** the apps' SQLite databases are changed through SQL (one column at a time), never byte
  substitution; the torrent client's resume files through a real bencode reader and writer.
* **LL-140** the health hook makes the cheap live hardlink test and reads the clients' network mode before
  anyone builds a theory from error volume.
* **LL-200** removing a poisoned queue item: `skipRedownload=true` with `blocklist=true` (the stalled-repair
  script's removal does exactly that); a known-fake release re-grabbed by an immediate re-search is a loop.
* **LL-445** the compose project is recreated by a converge; `docker compose up` does not pull
  (images are pinned by digest, nothing floats), so a repeated converge changes nothing.
* **LL-515** indexers the managers' test query can never validate retry in Prowlarr's six-hourly sync and
  show up as a climbing validation-error count: remove them from Prowlarr rather than excluding the noise.
* The request app keeps **its own** root-folder settings (`settings.json`: `activeDirectory`), separate from the
  managers'; the migration maps both.
* The filename blacklist (`qbittorrent-excluded-file-names.txt`, executables, scripts, archives, office
  documents, samples) is carried **without** its audio, image, cue, log, ebook and comic entries
  (`*.flac`, `*.mp3`, `*.jpg`, `*.pdf`, `*.cbz`, ...): this stack runs a music manager and keeps books, and
  the cleanup would have deleted those downloads on sight. The cleanup script also never deletes a file
  with such a suffix whatever list it is given (tested). `*.torrent` stays out: the client needs its own
  metadata files. **The migrated `qBittorrent.conf` still carries the old `Session\ExcludedFileNames`
  setting** (the client refuses those names at download time): review it in the client's settings after the
  import if music or book torrents are wanted.

## Migration: `tools/migrate/media_automation.py`

Reads the old volumes (`<prefix><app>_config/_data`) or this module's own `config/` layout, builds
`config/` **beside** the target (`<target>.partial`) and renames it into place only after it verified;
an existing target is moved aside (`.before-import`), never deleted. The destructive guards are in the
tool's header and tested: it refuses `/`, shallow paths, a target equal to or nested with the source, a
target outside `--data-root`, a target that is or lies in or around the library root, a symlinked or
mounted target, an unrelated non-empty target, a leftover `.partial`; it follows no symlink of the source.

* Paths are rewritten old to new **in one pass, longest prefix first** (`--map /media=/srv/media`: the old
  containers saw the library at `/media`), in every database column (SQL, parameterised), in the settings
  files, and (bencode) in the torrent client's resume files.
* Hosts are rewritten by whole token (`--strip-host-prefix media-core-` turns every old container name into
  the service name; `--host-map media-core-jellyfin=<the new media server host>` for the one that is not
  part of this stack; a stale container IP such as the one Prowlarr's download clients carry is fixed with
  `--host-map <ip>=gluetun`, reported otherwise).
* Verification re-reads the new tree: per-app counts (series, episode files, films, film files, artists,
  albums, track files, indexers, download clients, applications, root folders, requests, resume files)
  must equal the source; the managers' `config.xml` (the API key) must be byte-identical (compared by hash,
  never printed); an unrecognised schema, a missing manager and an empty primary table are errors, as is
  an import whose counts are all zero. `--owner UID:GID` and `--seerr-owner` set ownership (run as root);
  `--skip-covers` leaves the cover art for the apps to download.
* Stop the old stack (or point at a snapshot) before the final copy; run the import against the new
  target with the new stack **stopped**, then start it and run `health`.

    python3 tools/migrate/media_automation.py counts /srv/archive/.../volumes --prefix media-core_
    python3 tools/migrate/media_automation.py import /srv/archive/.../volumes /var/lib/hnx-modules/media-automation/config \
      --prefix media-core_ --map /media=/srv/media --strip-host-prefix media-core- \
      --host-map media-core-jellyfin=<media server host> --host-map <old container ip>=gluetun \
      --owner 101000:101000 --seerr-owner 1000:1000 --data-root /var/lib/hnx-modules/media-automation

## What the overlay must supply (checklist)

* `lab/modules.yml`: the slot `media-automation`, provider `media-automation`, an instance name that is not
  the module's id (the row is renamed to it), placement `server` on the media guest;
  `grants.egress.media-automation.server: [internet]`; `public_routes` only if the request app is to be published (the row's `public_hostname` is the site's value).
* The registry row bound as the module declares it (host = the guest, `version` = `product.version`), plus
  the lab's own standing/backup/scope.
* Guest: >= 6 CPU, 12 GiB, 60 GB, the `base` baseline, **docker_engine**, the library as a **virtiofs share
  of the host dataset mounted at `media_automation_library_path`** (and its marker file), `/dev/net/tun`.
* Group variables: `media_automation_logical_id`, **`media_automation_vpn_outbound_subnets`** (required: private, shared, link-local or loopback CIDRs only; the
  lab subnets the interfaces are reached from, as CIDRs), `media_automation_vpn_input_ports` (the provider's
  forwarded port, if any), `media_automation_vpn_server_hostnames` (optional), `media_automation_timezone`,
  `media_automation_uid`/`_gid` (the ownership decision above), `media_automation_library_path` if not
  `/srv/media`.
* Secrets seeded in the store: the four above.
* Firewall: the guest admits the lab clients (and the operator) to 8989, 7878, 8686, 9696, 8080, 6789, 5055,
  8265; nothing inbound from outside the lab. **Egress** from the guest: the VPN endpoint (UDP, the provider's
  server pool; the port is the provider's WireGuard port), the indexers, usenet providers and the managers'
  metadata hosts (the module declares `internet`; the overlay's grant and the firewall implement it).
* Run the migration, then `install.yml`, then `health`.

## Operator-owned

The VPN account details and a **live download test** (a small torrent and a small usenet item through the
tunnel, then a hardlinked import into the library) cannot be done by the module or its tests; the first
deploy also verifies that the images that have no user setting (Tdarr) and the images run with a user
override (the managers, the download clients, with their config directories owned by it) start as expected
on the guest.

## Hooks and upgrade

`readiness` (engine, inputs, library mounted, the four secrets resolve, `/dev/net/tun`), `health`,
`backup` (the data root only), `export` (every app's config, with the stack stopped, restarted whatever
happened), `restore` (hash-checked archive, no link, staged then swapped, the previous config kept as
`config.before-restore`), `upgrade` (one app's pin: `-e media_automation_upgrade_app=<app> -e
media_automation_target_image=<repo:tag@sha256:...>`; the config is exported first, since the managers
migrate their databases on first start and cannot go back). `remove` exports first and leaves the data
root, the helper units and the library.

Tdarr keeps its database (libraries, accounts, flows) in `config/tdarr/server` (`/app/server`). A container
made before that mount holds the only copy itself: the next converge stops it, copies the database out and
only then replaces it (`tasks/tdarr-data.yml`); a converge that stops part way is run again. With
`media_automation_start: false` it refuses instead, since the compose file it would write costs the database
at the next start. Do not remove or recreate that container by hand before (`docker compose down`,
`docker rm`). From then on the export holds the database too; `restore` of an older export, which has none,
keeps the live one.

Tdarr 3.04.00 to 3.13.00: a test run on one host with one library and one account kept both, and 3.04.00
started again on the same directory, so going back is pinning the old image. The bundled FFmpeg moves from
7 to 8 (since 3.08.00): custom FFmpeg arguments that use options removed in 8 fail. 3.13.00 adds an MCP
endpoint, off until an administrator turns it on (Tools, MCP).

`roles/media_automation/meta/argument_specs.yml` repeats the variable table once per hook entry point
(main, health, readiness, backup, export, restore, recover, upgrade), as the ansible argument validator
requires; the variable list is the role's `defaults/main.yml`.

## Running without Tdarr

`media_automation_tdarr_enabled: false` (default `true`) leaves Tdarr out: no service, image, port, directory or
health check. The next install removes its container (`compose up --remove-orphans`, this project only); the other
containers are not recreated. Its folder `config/tdarr` under `media_automation_data_root` and the scratch directory
`media_automation_cache_dir` are **not deleted**: remove them by hand when you no longer want them. The export leaves
the folder out and `restore` keeps the live one. Setting the switch back to `true` starts Tdarr on the old folder.

A Tdarr container made before `config/tdarr/server` was mounted holds the only copy of its database, and removing
it loses it. To keep it, install once with the switch `true` (the database is copied out), then set it `false`.

## Tdarr and NZBGet are never on a LAN address

Tdarr has no authentication the role can vouch for, and NZBGet keeps the image's well-known default login,
so neither web interface is published on the guest's LAN address. `media_automation_ui_bind` (default
loopback) is where they publish, `hnx_edge_bind_problem` refuses a plain LAN address in `validate`, and
Tdarr's node port (8266) is published nowhere (the internal node reaches the server inside its container).
A site that wants either interface in a browser adds a row of its own (`auth: idp`, a `public_hostname`, the
site's `grants.public_routes`) in its lab registry, so the edge forwards to it behind its forward auth; the
edge reaches it on the loopback when it runs on this guest, or on an address listed in
`media_automation_edge_link_addresses` (an overlay address of this guest).
