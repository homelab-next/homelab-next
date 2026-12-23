

https://github.com/user-attachments/assets/26f2b18f-5bb7-4279-a942-67b024ce8b1e

<!-- SPDX-License-Identifier: Apache-2.0 -->
# ci-runner: an ephemeral CI runner pool

A feature module that keeps **N CI job slots** on one host. Every job runs in a **fresh VM**
booted from a **golden image** built from a pinned base cloud image and a pinned runner agent,
with **one single-use runner registration**; the VM powers off after its one job and every file
of it (disk, seed, registration) is destroyed before the slot takes the next registration.
Nothing carries from one job to the next.

## How it works

```
trusted side (holds the forge credential)          runner host (holds no forge credential)
  hnx-ci-feeder  --ssh, key forced to "feed"-->  spool/<name>.jit
                                                   |  atomic rename (one slot per registration)
                                                 slots/<n>/  disk.qcow2 (copy-on-write over the golden image)
                                                             seed.iso   (the registration only)
                                                   |  KVM guest, user-mode networking, as hnx-<id>
                                                 job VM: one job, then power off -> slot emptied
```

* **Slots** are `hnx-<id>-slot@<n>.service` units (`Restart=always`). One run of the unit is one
  job: empty the slot directory, claim the oldest spooled registration by `rename(2)`, create the
  overlay disk and the seed, boot the VM, wait for it to power off (killed at
  `ci_runner_job_timeout_s`), keep the console's tail as `slots/<n>.last.log`, empty the directory.
* **The golden image** is built once per (base digest, agent digest, build seed): the base image is
  booted with `templates/build-user-data.j2`, which installs the toolchain the CI workflows expect
  of a hosted image (a container engine with compose and buildx, compilers, git, jq, python, zstd,
  ...), the runner agent (checked against its sha256), and a `hnx-ci-job` unit that runs the agent
  with the seed's registration and powers the VM off on success *and* failure. It then resets
  cloud-init so every job VM is a new instance. The image is kept only when the build printed its
  marker on the console; it is built beside the current one and `images/current` is re-pointed, so
  a running job is never interrupted (each slot takes the new image at its next run).
* **The canary**: a newly built image is booted once more, as a job VM with no registration, before
  it is installed. It checks what a job's start needs and the image can show: the job-started hook
  is named with a suffix the agent accepts, accepts a push to main and refuses another, the agent
  and the container engine start as `runner`, the job unit is there. An image that fails is thrown
  away, `images/current` keeps the old one, and the install fails with the console's tail. It runs
  no job of the forge: registration and the agent's dialogue with the forge are not covered.
* **The feeder** (`files/hnx_ci_feeder.py`) runs where the forge credential already lives. It
  mints one just-in-time registration per idle slot (plus a small buffer), pushes it over SSH to
  the host's forced command, deletes registrations that were orphaned (offline, not busy, neither
  spooled nor held by a slot), and with `--selection-var` sets a repository variable (the workflow's switch) to `on` while the
  host answers and to `off` after `--down-after` seconds without it, so new workflow runs are not
  routed to a pool that is gone.

## Isolation

* **No state between jobs**: a fresh copy-on-write disk per job over a read-only golden image, the
  slot directory emptied before and after; docker, if a job uses it, runs inside the job VM.
* **No credential on the host**: the host holds single-use registrations only; the feeder's key
  logs in as the slots' account, and its root-owned `authorized_keys` entry is
  `restrict,command="... hnx-ci-slot feed"` (no shell, no forwarding, no terminal). Every file of
  the pool is that account's alone (0700 directories, 0600/0400 files).
* **Network**: the job VMs use user-mode networking, so their traffic leaves the host as the slots'
  account. The egress table (`templates/egress.nft.j2`) lets that account reach the resolvers on
  port 53 and public addresses on `ci_runner_egress_tcp_ports`/`ci_runner_egress_udp_ports`, and
  refuses every private, shared (CGNAT and tailnet) space, loopback (the VMs' gateway is the host's
  loopback), link-local, multicast and reserved range and all IPv6, then denies the rest. The slot
  unit refuses to start while the table is not loaded. The site adds the hypervisor's firewall for
  the guest (default-deny out, the same public-only allows) and places the guest on a zone that
  reaches no lab network.
* **Untrusted code**: a public repository's fork pull requests must never be routed here. The
  workflow side (route same-repository events only; fork events always to hosted runners) and the
  forge's fork-approval policy are the repository's settings, not this module's.

## Jobs from a private repository

The job-started hook accepts a push to `main` or a same-repository pull request, from `ci.yml`, and nothing else.
`ci_runner_private_jobs` adds, per repository, one workflow file and its events (any of `push`, `pull_request`,
`merge_group`, `schedule`, `workflow_dispatch`): push, schedule and dispatch on `main`, pull requests from the
repository itself, the merge queue of `main`. The list is baked into the golden image, root-owned, so a change
builds a new image.

```yaml
ci_runner_private_jobs:
  - {repository: example/private, workflow: checks.yml, events: [pull_request, merge_group, schedule]}
```

**List private repositories only.** In a public one anybody can open a pull request with its own workflow files; the
hook's narrow default is what keeps those off the pool. The repository must also be one the feeder serves (`--also`).

## Inputs (required, no defaults)

| Input | What |
|---|---|
| `ci_runner_logical_id` | the instance id |
| `ci_runner_base_image_url`, `ci_runner_base_image_sha256` | the base cloud image (an x86-64 image of the hosted runners' distribution) and its digest |
| `ci_runner_agent_url`, `ci_runner_agent_sha256` | the runner agent's release archive and its digest |
| `ci_runner_feed_pubkey` | the feeder's SSH public key |
| `ci_runner_resolvers` | the host's resolver addresses (the only private addresses a job VM reaches, on 53) |

Optional: `ci_runner_toolcache_pythons` (a list of `{url, sha256}` of the setup action's python-versions archives) puts those Pythons in the golden image's tool cache (`/opt/hostedtoolcache`), so a job's setup step finds one and downloads nothing.

The slot size (`ci_runner_slots`, `_slot_vcpus`, `_slot_memory_mb`, `_slot_disk_gb`) is the site's;
the readiness hook refuses a host whose memory cannot hold every slot at once.

## Placement

One `runner` host role, a VM with **nested virtualisation** (a host-passthrough CPU type on a
hypervisor whose KVM module allows nesting): readiness fails without `/dev/kvm`. Grant its
internet egress (`grants.egress.ci-runner.runner: [internet]`).

## The feeder

Run it on the trusted side, e.g. as a user service:

```sh
hnx-ci-feeder --repo <owner>/<name> --host <slots account>@<runner host> --ssh-key <key> \
  --known-hosts <file> --labels self-hosted,linux,x64,<pool label> --selection-var <SWITCH VARIABLE>
```

One feeder can serve several runner hosts: give `--pool <tag>=<account>@<host>` once per host
instead of `--host`/`--tag` (the two forms are exclusive; the key and known-hosts file are shared,
tags are letters and digits and unique). Each host is fed from its own status and `--buffer`, its
registrations are named `hnx-ci-<tag>-...`, and orphans and idle runners are judged only within
that prefix, so one host's spooled registrations are never another host's orphans. A second
repository (`--also`) is served on every host, with names `hnx-ci-<tag>-<also tag>-...`.
`--reserve N` keeps N slots of every host free of the main repository's jobs, so that the second
repository's never wait behind them. `--warm N` lets at most N runners of the main repository wait
for a job on every host, tops them up as jobs take them, and never releases one. Without it they
take every free slot and are deleted when the second repository's jobs need one; the forge can
still hand a job to a runner deleted less than a minute before, and that job ends as cancelled
without having started. Use it together with `--also`. The selection variable stays `on` while any host answers and goes `off` only when none has for
`--down-after`; a host that fails does not stop the others' round (the round still reports it).

```sh
hnx-ci-feeder --repo <owner>/<name> --ssh-key <key> --known-hosts <file> \
  --pool pma=<account>@<host a> --pool pmb=<account>@<host b> --selection-var <SWITCH VARIABLE>
```

The forge's REST allowance is shared by everything under the same account, so the feeder asks
little:

* A second repository's queued jobs are asked once for all hosts, in the first round at least
  `--demand-interval` seconds (default 15) after the last question. So the question goes out every
  `--demand-interval` rounded up to whole rounds: every round with the default `--interval` of 15,
  about every 15 seconds with `--interval 5`, and every 30 seconds with 15 and a demand interval
  of 20. A short `--interval` keeps the hosts' status and the head start over SSH quick.
* GETs are conditional (`If-None-Match`); an unchanged answer (304) does not count against the
  allowance.
* On a rate limit (any 429; a 403 with no calls remaining, with `retry-after`, or naming a
  secondary rate limit) the feeder sends nothing until the time the forge names, or for a minute
  when it names none, an hour at most. It says so once when that starts and once when
  it ends, keeps watching the hosts, and does not switch the selection variable off for it.
* Once an hour it prints how many REST calls it sent and how many were answered 304.

The token comes from `HNX_CI_FORGE_TOKEN` or, by default, the forge CLI's stored login
(`--token-command`); it needs administration of the repository's runners, never leaves the
feeder's process and is never printed. Health on the host fails when no slot holds a registration
and none is spooled (the feeder is not running).

## Lifecycle

* **upgrade**: change a pin (URL and digest together); the next converge builds the new golden
  image beside the old one. Old images are kept for the operator to delete.
* **remove**: stops the slots and the table's unit, removes units, scripts, configuration and the
  feed key; the data root (the images) is kept. No data is owned, so nothing is exported.

## Putting the test shards on the pool

Two repository variables steer `.github/workflows/ci.yml`. `HNX_CI_POOL` (the feeder's switch above) sends the light
jobs to the pool. `HNX_CI_SHARDS_POOL` is a second, manual switch for the 48 test shards and `test-ok`: while it is
`on` **and** the pool conditions hold (a push, or a pull request from this repository, and `HNX_CI_POOL` `on`) they run
on the pool; with it off or unset, or for a fork's pull request, they stay hosted. Use it when the hosted queue is
deep (operator ruling 2026-12-19 18:40). The pool is two hosts with about 64 job slots: one run's 48 shards fit beside
the pool's own jobs, and a second run at the same time queues behind them, so leave it off while the hosted runners
start a job within seconds (500 at once since 2026-12-20). The operator or lead flips it:

    gh variable set HNX_CI_SHARDS_POOL --body on -R homelab-next/homelab-next
    gh variable set HNX_CI_SHARDS_POOL --body off -R homelab-next/homelab-next

A shard takes about 13 minutes on the pool against 7 hosted, so the suite time budgets are multiplied by
`suite_budget_pool_scale` in `pyproject.toml` (the one place, with the measured ratio and its date) whenever the shards
ran there; `HNX_SHARDS_ON_POOL`, set once at the top of `ci.yml`, tells the shards and `test-ok` which case applies.

Follow-up, not built:

* Switch `HNX_CI_SHARDS_POOL` automatically from the hosted queue's depth (the feeder or a scheduled job sets it, with a
  hysteresis so it does not flap).

## pr-guard: the required workflow

`.github/workflows/pr-guard.yml` is meant to be an organization-required workflow (ADR-0046 decision 2), so GitHub runs
main's copy and a pull request cannot edit it. It runs main's `tools/pr_guard.py`. The required checks of the "Main"
ruleset (`test-ok` and the rest) already hold a pull request to its tests, so the guard repeats nothing: **a pull request
that could not have switched the tests off passes in seconds, whether `ci` passes or fails.**

A pull request that could is one whose own changes (from the merge base) touch a workflow, a composite action,
`tools/docs_lane.py`, `tests/docs_readers.txt`, `tools/pr_guard.py`, `tools/test_selection.py`, what the `lane` job
imports from the checkout (`homelabnext/__init__*`, `homelabnext/gitbase*`, `homelabnext/_version*`) or a top-level name that shadows a
standard library module. For it, the `test (3.13, n/N)` check runs (N is the repository variable `HNX_TEST_SHARDS`, 48
unless set) on the head commit must have completed with success; skipped is a failure. A shard that passed ran what ci
selected for it (`tools/test_selection.py`), and the guard cannot tell that from a full run. For these pull requests only,
the job still polls the checks API every minute for at most two hours (`WAIT_TIMEOUT_SECONDS`) and is red when a shard is:
only the check runs show that the tests ran, and reading the pull request's files cannot.
It is not required until the operator applies the organization ruleset.

Canaries, to run once that ruleset is applied (each pull request is closed unmerged afterwards):

* A pull request that edits `ci.yml` so `test-ok` passes with the shards skipped is not mergeable: pr-guard fails.
* A pull request that deletes `pr-guard.yml` on its branch still gets the check, run from main.
* A real documentation-only pull request passes.
