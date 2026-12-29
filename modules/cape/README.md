

https://github.com/user-attachments/assets/86948754-312a-4049-a1c1-40371dbd7dc2

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `cape`: contained sample analysis for the lab's self-audit

A feature module ([module manifest](../../docs/modules.md)) that packages
[CAPEv2](https://github.com/kevoreilly/CAPEv2), the sample-analysis sandbox, on a **contained guest**
as the **dynamic-analysis backend of the lab's AssemblyLine self-audit pipeline**: AssemblyLine's CAPE
service submits the files the lab's own defences collected to this sandbox and pulls the reports (see
"Used by AssemblyLine"). It has no dependency on the `assemblyline` module and can be used alone; the
results export below is the secondary path, for the lab's lake or vault. It is **not a slot provider** and has no conformance target. It only packages the tool: which
files are analysed, and when, is the operator's.

**Scope:** lab-owned sample analysis and self-validation of the lab's own detections. Use outside the
lab needs explicit permission.

**Status: a first, honest draft of a large tool.** It has been checked statically and by unit tests
(manifest, argument specs, the nested-virtualization pre-check with fakes, the rendered
configuration, the results script). **It has not been converged on a real guest.** "What is deferred"
below says what that leaves open.

| | |
|---|---|
| Kind | feature, no slot, no registry row, no public route, no SSO, no reverse proxy |
| Product | CAPEv2, pinned by commit (`cape_source_ref`), licence GPL-3.0 (its `LICENSE`) |
| Host role | `server`: kind `vm`, **exposure `isolated`**, baseline `base`, footprint 16 vCPU, 64 GB, 500 GB |
| Host capability | **nested virtualization** (`/dev/kvm` and the CPU's `vmx`/`svm` flag): required and checked, never configured |
| Role | `cape` (role interface v1), not a compose app: upstream installs it natively |
| Requires | `cap:secrets` (the administrator's, the database's and the API client's credentials, read by name at deploy time) |
| Egress | install and upgrade only, optional; none at run time (see Egress) |

## What it is

The role installs CAPEv2 with **upstream's own installers** (the pinned tree's `installer/kvm-qemu.sh`
for QEMU and libvirt, and `installer/cape2.sh base` for the sandbox, its PostgreSQL database, its
web UI and its systemd services), under the users and paths upstream expects (system user `cape`,
tree at `/opt/CAPEv2`, services `cape`, `cape-processor`, `cape-web`, `cape-rooter`). On top of that
it defines **one KVM analysis guest** from an image the site provides, on an internal libvirt network,
writes the sandbox's settings as drop-ins, sets the web administrator and exports results.

## The containment model

Three layers, none of them the hypervisor's:

1. **Placement.** The host role is `exposure: isolated`. The schema has no `contained` value, so
   `isolated` is used with this documented **site rule**: the guest it lands on is marked
   `isolated: true` in the site selection, sits on a network segment with no route to the rest of the
   lab, and carries no other module's role. The loader refuses the selection otherwise. The install
   needs the internet once; the site opens that as a time-boxed grant (the manifest's egress is
   optional), and removes it after the install.
2. **The analysis network.** The analysis guest is attached to a libvirt network with **no
   `<forward>` element**: an isolated network, so the host never routes the guest anywhere. The
   converge reads the defined network back (`virsh net-dumpxml`) and **refuses** a network whose
   reach is not the one chosen, and the health hook checks it again. The sandbox's routing is set to
   `route = none` and `internet = none`.
3. **Samples stay on the guest.** The results export reads only each task's `reports/report.json`.
   The analysed file, dropped files, memory dumps and screenshots are never opened by it.

The web UI and the REST API listen on the **guest's own address only** (`GRANIAN_HOST` in upstream's
`conf/cape-web.env`; `0.0.0.0` is refused). Sign-in is required (anonymous browsing and
self-registration are off), the API needs a token, and the administrator's password is read **by name**
from the secret store at every converge and never printed (the tasks that touch it are `no_log`; the
database password reaches upstream's installer through a `0600` file that is removed after the run).

## The nested-virtualization requirement

An analysis guest is a KVM virtual machine inside this guest, so the host this guest runs on must
expose hardware virtualization to it. That is a property of the **hypervisor** and, per
[ADR-0012](../../docs/adr/0012-hypervisor-is-not-modular.md), the hypervisor is not modular and not
this module's to configure. The role therefore **requires and checks**: `tasks/kvm_check.yml` runs in
the readiness hook (before the installers) and at the start of every converge, reads `/dev/kvm` and
the CPU flags (`vmx` or `svm` in `/proc/cpuinfo`), and **fails with a message naming what is missing
and whom to ask** (the host's owner: expose the virtualization flag to the guest, and place the module
on a guest that has it). It changes nothing. Two role settings (`cape_kvm_device`,
`cape_cpuinfo_path`) exist so the check can be tested against fakes.

## What the site must provide

- A guest on a host that exposes nested virtualization, marked isolated in the selection
  (16 vCPU, 64 GB, 500 GB or more; the analysis guest itself takes `cape_analysis_vcpus` and
  `cape_analysis_memory_mb` of that).
- **A prepared qcow2 image of the analysis OS** at `cape_analysis_disk_path`, with the sandbox's agent
  installed and set to start, the static address `cape_analysis_guest_ip` on the analysis network, and
  the host's `cape_analysis_gateway` as its gateway. The module **never downloads an OS**, and uses the
  image **in place** (give it a copy of its own, it will be written to and snapshotted).
- The analysis network's addresses: `cape_analysis_gateway` (the host's) and `cape_analysis_guest_ip`
  (documentation-range addresses only in public examples).
- Three secrets in the secret store, by name: `cape/admin-password` and `cape/db-password` (16 or more
  letters and digits; the second goes into an installer's script, so nothing needing quotes) and
  `cape/api-token` (40 lowercase hex characters: the REST API client's token).
- The install-time egress grant (below).
- **Firewall rows, when the guest's own filter or the hypervisor's drops what is not listed.** The analysis machine
  is inside this guest, yet its traffic passes the guest's own filter: out to `cape_analysis_guest_ip` on
  `cape_analysis_agent_port` (the agent), in from it on 2042 (the results). Without them the converge waits for
  an agent that is running and cannot be reached. A client such as AssemblyLine needs `cape_web_port` in.

## Settings

Every setting is an argument of the role (`meta/argument_specs.yml`, validated before any task runs).
The ones a site sets: `cape_logical_id`, `cape_analysis_gateway`, `cape_analysis_guest_ip`,
`cape_analysis_disk_path` (required); `cape_source_ref` (the pinned commit, 40 hex; the checkout is
**refused** at anything else), `cape_bind` (default the guest's `ansible_host`), `cape_web_port`
(8000), `cape_analysis_egress` (`none` default, or `nat`), `cape_analysis_domain`,
`cape_analysis_vcpus`, `cape_analysis_memory_mb`, `cape_analysis_arch`, `cape_kvm_commands`
(default `[all, libvirt]`, upstream's `kvm-qemu.sh` commands; note that its `all` also changes GRUB,
sysrq and TCP settings of the guest, and a site that dislikes that narrows the list),
`cape_source_archives` (what `kvm-qemu.sh` builds from, with checksums), `cape_community_ref` (the signature set's commit),
`cape_update_proxy`, `cape_analysis_create_snapshot` (default true), `cape_analysis_domain_managed` (default true), `cape_admin_login_ref` and `cape_db_login_ref`.

**The analysis network's egress policy** is `cape_analysis_egress`:

- `none` (default): an isolated libvirt network. No route out, no NAT.
- `nat`: libvirt NAT to the host's uplink. A site choice for an analysis that needs the internet; it
  widens the containment above and the site owns that decision. Whatever reaches out should be
  watched; the lab's own network controls apply, not this module's.

**Libvirt's own `default` network** is routed out with NAT, and libvirt starts it at every boot. Nothing
here uses it, so the install takes it down and out of the boot (never undefines it) and the health hook
fails while it is up. `cape_default_network_off: false` leaves it alone.

## Used by AssemblyLine

The primary client is the AssemblyLine 4 **CAPE service** of the lab's self-audit pipeline (built by
the `assemblyline` module, not here). The interface, from CAPE's own API documentation
(`docs/book/src/usage/api.rst` and `web/apiv2/urls.py` in the pinned tree):

- **Endpoint:** `http://<guest address>:<cape_web_port>/apiv2/` (default port 8000), plain HTTP on the
  contained segment; the REST API is the web server's `/apiv2/` prefix, not a separate port.
- **Who may connect:** the addresses in **`cape_api_allowed_sources`** (a list of IPv4 addresses, for
  the AssemblyLine service's hosts). **The default is empty: the guest itself only.** The role writes
  the web server's bind address and an `nftables` table (`inet hnx_cape`, applied by
  `cape-api-filter.service` before the web UI starts) that drops the web port for every other source;
  the health hook checks that unit.
- **Auth:** token authentication (`token_auth_enabled = yes` in `api.conf`). The client sends
  `Authorization: Token <token>`. The token is the secret named by **`cape_api_client_login_ref`**
  (default `secret:cape/api-token`, 40 hex): the role installs it for the account `cape_api_user`
  (default `assemblyline`) at every converge, replacing any other token of that account, and **the
  client reads the same secret by name**. It is never printed or written to a file by the module.
  The API user's own limit (its profile's subscription, the throttle a token meets) and both limits in api.conf are set to `cape_api_ratelimit` (default 600/m; upstream's 5/m refuses the service's polling with 429 within a minute).
- **Calls the client uses:** `POST /apiv2/tasks/create/file/` (submit a file, returns the task id),
  `GET /apiv2/tasks/status/<id>/` and `GET /apiv2/tasks/view/<id>/` (progress), `GET
  /apiv2/tasks/get/report/<id>/` (the JSON report; `<id>/<format>/` selects another), `GET
  /apiv2/machines/list/` and `GET /apiv2/cuckoo/status/` (capacity and liveness).
- **Not set up by this module:** the AssemblyLine side (its service configuration, its own secret
  handling, the network path between the two guests), and per-task options such as the machine or
  platform the client asks for. Those live in the `assemblyline` module and the site's network rules.

## Results (secondary export for the lake or vault)

`cape-results.timer` (every five minutes, UTC; `cape_results_timer`) and the export hook run
`cape_results.py export`, which turns each **finished** analysis (one with a
`reports/report.json`) into:

- `results/<task id>/report.json`: the sandbox's JSON report, copied atomically;
- `results/summary/<task id>.json`: one record: `task_id`, `sha256` (of the analysed file),
  `started` and `ended` (UTC, ISO 8601), `score` (the report's malscore), `signatures` (how many
  fired), `report_sha256`;
- `results/summary.jsonl`: all records, one per line, for the lab's lake or vault to consume.

A field the report lacks is `null`. A report that did not change is not rewritten. A **snapshot**
(`export/<stamp>/files/…` plus `listing.jsonl` with size and sha256 per file) is written by the export
hook, checked and restored by the restore hook, and never overwritten. A snapshot is root's alone: the
restore runs as root, which reads it, and writes each file as the owner of the results tree. The `results` dataset in the
manifest is exactly this tree. How the lab's lake or vault ingests it is the site's: this module
writes the files and does not push them anywhere.

## Egress

- **Install and upgrade:** the guest needs the internet: the pinned checkout from GitHub, the
  distribution packages, and everything upstream's installers fetch (QEMU and libvirt sources, the
  Python packages, MongoDB, Suricata and more: read the pinned tree's `installer/` before the first
  run). The manifest declares this optional and install-time only.
- **What is checked on the way in.** The QEMU and libvirt archives are fetched by the role first and refused at
  another checksum than `cape_source_archives` records: upstream's own signature check runs without the developers'
  keys and stops nothing. The public signature set comes at one commit (`cape_community_ref`), and a set that did
  not arrive is a failure; upstream's installer reports success either way. The Python packages are locked upstream.
- **Through a proxy** (module `update-relay`): apt, git, curl and uv take the run's `http_proxy`/`https_proxy`, which
  `sudo` must be told to keep (`Defaults env_keep`), since the installers call it. The signature set's script reads
  neither: set `cape_update_proxy`. `libvirt.org` redirects to `download.libvirt.org`.
- **Runtime:** none. The analysis network has no route out by default, and the sandbox is not
  configured to fetch anything. A newer signature set is a new `cape_community_ref`, converged while the site
  holds a window open; Suricata's rules are updated by hand in the same way.

## Lifecycle

- **install** (`playbooks/install.yml`): readiness (nested virtualization, secrets, the image), checkout
  at the pinned commit, upstream's installers on a first install only (a stamp records the commit), the
  drop-ins, the analysis network and guest (the guest is booted once, the agent's answer awaited and a
  running-state snapshot taken, then powered off), the web administrator, the export timer.
  Re-converging changes nothing.
- **upgrade** (`playbooks/upgrade.yml -e cape_target_ref=<40 hex>`): validates and records the bump,
  exports the results, checks the new commit out, syncs the locked dependencies and migrates the web
  database, restarts.
- **remove** (`playbooks/remove.yml`): exports the results first, stops the services, powers off and
  undefines the analysis guest, takes the network down, deletes the module's generated configuration.
  **Kept** for the operator: the data root with the export, the sandbox tree and its sample store (on
  this guest, which is destroyed to dispose of the samples), the site's image, and **the secrets**
  (the identifier `cape` is `on_remove: keep`).

## Documents (Office and PDF)

On some Windows builds Office and the PDF reader do not survive upstream's monitor. Two settings, both off by default:

- `cape_analysis_office_exclude_apis` (the hook of CAPEv2 issue 3512 is `NtProtectVirtualMemory`): Office stays
  monitored without the named hooks (with them the monitor deadlocks and no window opens; what goes through them is
  not recorded). For Office, whatever the task asks, **sleeps are not fast-forwarded** (with fast-forwarding Office
  shows a window and crashes some seconds later) and **the simulated user is stopped** (its clicks in a document with
  pictures leave the guest unanswering until the run is given up). Nothing is clicked: what needs a click in the
  document does not happen. Excel is told to open a file whose extension does not match its format without asking.
- `cape_analysis_pdf_unmonitored`: a PDF opens without the monitor. There is then **no process tree and no behaviour
  score**, and AssemblyLine's CAPE service says "Sample Did Not Execute" although the file may well have been opened.

Both are CAPE's own per-package files under `analyzer/windows/data/packages/`.

### Did the document open?

With either setting, the affected documents write two lines to the analysis log. It is in every client's JSON report
(`debug.log`; in AssemblyLine the supplementary file `<task>_report.json`):

    hnx-open: window=yes from=25s to=190s
    hnx-events: started=none connections=0 defender=0

- `window=yes`: a window of Word, Excel, PowerPoint or Acrobat named the document, first seen and last seen so many
  seconds into the run. A short span means it went away again (closed by the simulated user, or the program crashed).
  The first sighting is written at once, so it is there even if the run is lost later.
  `window=no`: none did (the file was not opened). `window=unknown`: the windows could not be read.
- `started`: the programs that the reader started, with counts; `connections`: its connections outside the guest;
  `defender`: Defender detections in the guest. The events themselves are kept on the CAPE host, in the
  analysis's `aux/hnx-events.xml`.

No line means the report is from before this module version, or the package is not one of these.

### Run monitored and unmonitored

AssemblyLine's CAPE service can queue both (submission parameter `monitored_and_unmonitored`), for a whole
submission, not per file type: every Windows file then takes two runs. Leave it off and ask for it (or for
`no_monitor`) on the file that needs it.

## A guest that opens documents

The module takes the site's Windows image and does not build one. For documents the image needs, besides Python
and the CAPE agent: the office suite and the PDF reader (each started once, their first-run windows closed), the
Python package Pillow (screenshots), and a running snapshot taken after that. Antivirus in the guest must be off,
or it removes CAPE's own tools (on Windows 11 with tamper protection: offline, in the stopped guest's registry).
**A guest defined by hand** (UEFI, for one): set `cape_analysis_domain_managed: false`, give its name as
`cape_analysis_domain`, its disk as `cape_analysis_disk_path`, and give AssemblyLine's `windows_x64_images` the same
machine name. The module then writes no definition and never defines, starts, snapshots, powers off or removes the
guest; the converge refuses when the guest is not defined or has no snapshot `cape_analysis_snapshot_name`, which
the site takes. The other settings of the guest (vCPUs, memory, disk bus, network card) do not reach it. A rebuilt
host needs the definition and the snapshot by hand again. With the default (true) the module's BIOS definition is
defined over a guest of that name when the rendered definition changes; a check-mode run says so. Prove a new guest
with one harmless file per type (for example `proof.docm`, `proof.pdf`, `proof.bat`): a screenshot that shows it,
and the log lines above.

## What is deferred

Said plainly, because this is a first draft of a large tool:

- **One live converge so far** (2026-12, Ubuntu 24.04, 16 vCPU: about half an hour), with a
  Windows 11 image under legacy BIOS (the analysis guest has no UEFI).
- **Upgrade covers the dependency sync and Django's migrations only.** Upstream's alembic migrations
  of the task database (`utils/db_migration`) are not run; read the commit range first.
- **One analysis guest, one platform** (Windows). More guests, a Linux guest, a golden-image build and a
  snapshot rotation are not here; nor is the OS image itself, which is the site's by design.
- **Backup and restore cover the results tree, not the sandbox's task database or sample store.**
- **No firewall layer of its own** beyond libvirt's isolated network and the site's segment rules; no
  host `nftables` guard on the bridge, no monitoring contribution, no status source, no invariant.
- **The lake or vault ingest** of the results is the site's, and so is the AssemblyLine side of the
  interface above.
- **The client filter is a host rule**, not a segment firewall: the site's own segment rules are still
  owed for the path between the two guests.
- **Optional feeds** (signature and community updates, Suricata rule updates) are off, and not scripted.
- **TLS and SSO** for the web UI: none. It is on the guest's own address, reachable only from the
  operator's tooling by the site's network rules.
- **Placement is the overlay's:** nothing here names a guest, address or VM id.
