<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `ghidra`: static analysis for the lab's self-audit, on a contained guest

<a href="https://github.com/NationalSecurityAgency/ghidra"><img src="logo/logo.png" alt="Ghidra logo" height="48"></a>

<sub>Ghidra and its logo belong to the Ghidra project (U.S. National Security Agency). Shown only to identify the project. No endorsement implied.</sub>

A feature module ([module manifest](../../docs/modules.md)) that runs
[Ghidra](https://github.com/NationalSecurityAgency/ghidra) (Apache-2.0) in headless mode on a
**contained** guest, to statically analyse lab-owned files for the lab's self-audit and
self-validation. **Ghidra parses and analyses the files; nothing here ever executes one.** It is not
a slot provider and has no conformance target. A read-only MCP server,
[`hnx ghidra mcp`](../../docs/mcp-ghidra.md), lets the lab's agents read the results.

It is the **static-analysis stage of the lab's AssemblyLine self-audit pipeline** (the dynamic stage
is a separate sandbox module) and is usable alone: anything that can write the inbox contract below
can use it. See [Used by AssemblyLine](#used-by-assemblyline).

**Scope:** lab-owned files, analysed statically, on a contained guest. Use outside the lab requires
explicit permission.

| | |
|---|---|
| Kind | feature, no slot, no registry row, no public route, no SSO, no reverse proxy |
| Product release | Ghidra 12.2 (`ghidra_version`), asset date and zip sha256 pinned with it |
| JDK | the distribution's `openjdk-21-jdk-headless`, held to major version 21 |
| Host role | `server`: kind `vm`, **exposure `isolated`**, baseline `base`, footprint 8 vCPU, 32 GB, 200 GB |
| Role | `ghidra` (role interface v1) |
| Egress | install and upgrade only, optional (see Egress); none at run time |

## Placement: a contained guest, and only one

The host role declares `exposure: isolated`, so the loader **refuses the selection** unless the host
it lands on is marked `isolated: true` by the site (its contained zone): `hnx modules check` fails
and `render` produces nothing. The module picks no network, address or VM id; the site's overlay
places the guest. The generated network policy gives an isolated role no egress while it runs.

## What the role does

- **Release.** The zip `ghidra_<version>_PUBLIC_<date>.zip` is fetched from the project's public
  release page with `get_url` and `checksum: sha256:<ghidra_sha256>`: **a zip whose sha256 differs is
  refused and never unpacked.** The pin (12.2, `2c2cd776...a7be67`) is the sha256 the release notes and
  the asset digest both give. The tree is unpacked under `<install root>/versions/`, owned by root
  (read-only to the analysing user), `MAXMEM` is set in `support/launch.properties`, an install marker
  holding the verified sha256 is written last, `current` points at the tree and the zip is removed. A
  tree whose marker already holds the pinned sha256 is not fetched again.
- **JDK.** `openjdk-21-jdk-headless` from the guest's packages (it has `javac`, which Ghidra needs to
  compile the post-script); the role reads the JDK's `release` file and refuses to go on unless its
  major version is the pinned one.
- **Account and directories.** A system user and group (`hnx-ghidra`, no shell, home under the data
  root). Under `/var/lib/hnx-modules/ghidra`: `inbox/` (setgid `2770`, group-writable), `projects/`,
  `results/` (setgid `2750`, group-readable), `rejected/`, `home/`, `export/`, and `analysed/` when
  `ghidra_keep_analysed` is set, and `delivery/` (the delivery account's home) when one is named.
- **Analysis.** `hnx-ghidra-analyze.service` (oneshot) runs `hnx_ghidra_analyze.py run`. It is
  started by `hnx-ghidra-analyze.path` (`PathChanged` on the inbox) and by a sweep timer
  (`ghidra_sweep_calendar`, every 15 minutes). Per file:
  1. an entry that is not a regular file, is not named by 64 lowercase hex digits, is larger than
     `ghidra_max_file_bytes` or does not hash to its own name is **moved to `rejected/`** and never
     opened by Ghidra; a name starting `.` or ending `.part` is skipped (a sender writes under such a
     name and renames when done) and a file modified less than `ghidra_settle_s` ago waits for the next
     run;
  2. a file whose sha256 already has an `ok` summary is deleted (the same bytes were analysed);
  3. `analyzeHeadless` imports it into its own project (named by the sha256) with
     `-analysisTimeoutPerFile` and the post-script `HnxExport.java`, in its own process group with no
     shell and a minimal environment, killed after `ghidra_analysis_timeout_s`;
  4. `results/<sha256>.json` is written (after the output directory is complete) and the inbox file is
     deleted, or kept `0400` in `analysed/` when asked.
- **The summary** (`results/<sha256>.json`): `sha256`, `size`, `format`, `arch`, `bits`, `endian`,
  `compiler`, `language_id`, `function_count`, `imports_count`, `strings_count`, `decompiled_count`,
  `analysis_start` and `analysis_end` (UTC), `duration_s`, `outcome` (`ok`, `timeout` or `error`) and a
  fixed `detail` text on a failure. Beside it, `results/<sha256>/` holds `functions.jsonl`,
  `imports.jsonl`, `strings.jsonl` and `decompiled/<entry>.c`, bounded by `ghidra_max_decompiled`,
  `ghidra_decompile_timeout_s` and `ghidra_max_strings`.
- **The unit's confinement.** No network (`PrivateNetwork=yes`, `IPAddressDeny=any`, only `AF_UNIX`),
  no capabilities, `ProtectSystem=strict` with write access to the data root only, `NoNewPrivileges`,
  a memory ceiling (`ghidra_memory_max`) and a task limit. The JVM needs a writable, executable heap,
  so `MemoryDenyWriteExecute` is not set.

## Used by AssemblyLine

AssemblyLine is the pipeline's front door; this module is its static stage. The module builds none
of AssemblyLine's side; this is the contract between the two.

**Inbox contract** (`<data root>/inbox/`). For each file, the sender delivers, **in this order**:

1. the sidecar `<sha256>.json`: `{"sid": "<AssemblyLine submission id>", "sha256": "<sha256>",
   "submitted_utc": "2026-12-01T10:00:00Z", "source": "assemblyline"}` (at most 4 KiB; `sid` and
   `source` are `[A-Za-z0-9_.-]{1,64}`; its `sha256` must equal the name);
2. the file itself, named by its own lowercase sha256 (64 hex digits).

A name starting `.` or ending `.part` is skipped, so a sender may write `.<name>.part` and rename
when complete (rsync's temporary files do exactly that). A file with no valid sidecar is still
analysed, with `sid: null`. A sidecar whose file never arrives is moved to `rejected/` after
`--sidecar-wait-s` (a day). Everything that is not a regular file named by its own sha256 is moved to
`rejected/` and never opened by Ghidra; the sidecar is deleted with its file.

**Reference transfer: rsync over ssh, pushed by the AssemblyLine guest.** Set
`ghidra_delivery_user` (for example `al-delivery`) and `ghidra_delivery_public_keys` (one
`ssh-ed25519` public key per sending identity). The role then creates that account in the module's
group and installs each key with `restrict,command="/usr/bin/rrsync -wo <inbox>"`: the key can write
under the inbox and nothing else (no shell, no pty, no forwarding, no read-back), and the
`authorized_keys` file is root's, so the account cannot change it. The sender runs, with the sidecar
first:

    rsync -e "ssh -i KEYFILE" --chmod=Fg+r SIDECAR.json SHA256 al-delivery@GUEST:

The network path (the sending guest reaching this guest's ssh port, and nothing else) is the site's
network model's, not the module's. A site that prefers another transfer leaves `ghidra_delivery_user`
empty and delivers to the same inbox contract by its own means.

**Results contract** (`<data root>/results/`, group-readable). Per analysed file, in this order of
appearance: `<sha256>/` (complete before) `<sha256>.json`, so **a summary file's existence means its
analysis finished**. The summary carries `sid`, `submitted_utc` and `source` from the sidecar
(`null` when there was none), plus `sha256`, `outcome`, the counts and the UTC start and end listed
above. AssemblyLine (or the lab's lake or vault export job) reads `results/*.json` for the
verdicts' inputs and `results/<sha256>/` for the detail; agents read the same files through
[`hnx ghidra mcp`](../../docs/mcp-ghidra.md), which shows the `sid` in `list_analyses` and
`get_summary`. Everything in the results derives from the analysed file and is untrusted content.

## Reading results (the site's)

The account that runs `hnx ghidra mcp` is added to the `hnx-ghidra` group so it can read `results/`;
its settings name `results_dir` (and optionally `projects_dir`). The server reads only what the
post-script wrote; it never runs Ghidra and never returns file bytes.

## Egress

Install and upgrade need the internet: the release zip from github.com and the JDK package from the
distribution's mirror. That is declared as one **optional** entry (`to: [internet]`) for the `server`
role: a site that grants nothing gets the module with no such egress, and one that lists `internet`
under `grants.egress.ghidra.server` opts in for the install and removes the grant afterwards. The
running unit has no network at all.

## Hooks

| Hook | What it checks or does |
|---|---|
| `main` | validates, creates the account and directories, installs and verifies the JDK, fetches and unpacks the pinned release, installs the scripts and the units, enables the path and the timer |
| `readiness` | the guest is Debian-family running systemd and the inputs are well formed (preflight) |
| `health` | the install marker holds the pinned sha256; the files and directories are there; the path and timer are active and the analysis unit has not failed; the unit has `PrivateNetwork=yes`; no inbox entry is older than `ghidra_stuck_minutes` |
| `backup` | writes a fresh export, then the guest's backup takes the data root |
| `restore` | checks an export snapshot, stops the path and timer, stages each listed file beside its target and renames it into place, starts them again whatever happened |
| `upgrade` | validates a newer release, its asset date and its 64-hex sha256 and records it as pending |
| `export` | writes the open-format exit copy (below) |

Run an upgrade with `-e ghidra_target_version=<x.y[.z]> -e ghidra_target_date=<YYYYMMDD>
-e ghidra_target_sha256=<64 hex>`; it needs the install-time egress again. The old tree stays under
`versions/` until the operator removes it.

## Data

Two datasets, each kept forever: the **results** and the **projects**. The export
(`export/<stamp>/files/<dataset>/<key>` plus `listing.jsonl`: key, size, sha256, dataset) is written by
`files/hnx_ghidra_analyze.py export`, staged in a sibling directory and renamed into place, regular
files only, never overwriting an earlier snapshot; `check` and `restore` refuse a key that leaves its
dataset, a link, a second hard link, an unlisted or altered file and an empty listing before anything
is written. The inbox and the kept analysed files are not data of this module and are not exported.
**Remove** exports first, stops and removes the units and the install tree, and keeps the data root
and the account for the operator to archive or delete.

## Operator-owed, in the overlay

1. **The guest and its placement**: a guest in the contained zone, marked `isolated: true` in the
   selection's host, with the module's `server` role on it.
2. **Delivery and reading**: the sender's ssh key(s) (`ghidra_delivery_public_keys`), the network path
   from the sending guest, the account that runs `hnx ghidra mcp` (added to the `hnx-ghidra` group)
   and the MCP server's settings.
3. **The grant** `grants.egress.ghidra.server: [internet]`, only for the install or upgrade change,
   deleted with it.
4. Group variables for `mod_ghidra_server`: `ghidra_logical_id`, and any limit that differs.

## Known limits

- Ghidra's analysis is heuristic: function boundaries, types and decompiled text are Ghidra's reading
  of the file, not ground truth, and an adversarial file can steer it. Treat every result as
  untrusted content.
- The first analysis of a file compiles the post-script (a few seconds) and the JVM start dominates
  small files.
- One analysis runs at a time (the unit is oneshot); a long file delays the files behind it.
