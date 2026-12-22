

https://github.com/user-attachments/assets/a3f9168d-6d13-464a-bdde-68af8d0c9399

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `stratus`: self-validation of the lab's own cloud detections

A feature module ([module manifest](../../docs/modules.md)) that packages the
[Stratus Red Team](https://github.com/DataDog/stratus-red-team) CLI (Apache-2.0, by Datadog) so the
lab can validate its **own** cloud detections against its **own** cloud account: the operator runs a
named technique in a lab-owned validation account and checks that the detection pipeline noticed it.
It is not a slot provider, listens on nothing, has no web page, no public route and no timer.

**Scope:** lab-internal self-assessment and control validation, against one lab-owned account the site
names. Use outside the lab requires explicit permission.

| | |
|---|---|
| Kind | feature, no slot, no registry row, no public route |
| Release | 2.38.2 (`stratus_version`), the Linux archives' sha256 pinned beside it (`stratus_sha256`) |
| Host role | `server`: kind `vm`, **exposure `isolated`**, baseline `base`, 1 vCPU, 2 GB, 10 GB |
| Role | `stratus` (role interface v1) |
| Requires | `cap:secrets` (the access key, read by name at deploy time) |
| Egress | install and upgrade fetch from the internet; a run calls the cloud provider's API (see Egress) |

## What the role installs

| Piece | What it does |
|---|---|
| CLI | the release archive, fetched from `stratus_release_repository` and **refused unless its sha256 is the pinned one**, unpacked into `<install dir>/<version>/stratus`. No container: the CLI is one static binary. |
| service user | `hnx-<id>`: a system account with no shell. Its home is the CLI's working directory (`<data root>/home`, 0700), where the CLI keeps its own Terraform copy and the state of every technique. |
| wrapper | `/usr/local/bin/hnx-stratus` (standard library only). The only intended way to start a run. |
| credentials | `<config>/aws/credentials` and `config`, **0600, owned by the service user**, written by a task with `no_log: true`, under the dedicated profile `stratus_aws_profile` (default `hnx-stratus`; the name `default` is refused). |
| settings | `<config>/stratus.json` (account, region, profile, allowlist, paths; no secret) and `<config>/stratus-cli.yaml` (a resource name prefix, default `hnx-selfval-`, and tags, so a stray resource is recognisable). |

## The operator-only start

There is **no timer and no unit**. Nothing runs until the operator starts it, as the service user:

```
sudo -u hnx-stratus hnx-stratus list              # the allowlisted techniques (--all: every AWS technique)
sudo -u hnx-stratus hnx-stratus status            # what is not cleaned up (--check-clean: exit 1 if anything)
sudo -u hnx-stratus hnx-stratus run <technique>   # warm up, run, then clean up, always
sudo -u hnx-stratus hnx-stratus cleanup <technique>
```

Started as any other user, the wrapper refuses and says so.

## The guard

Before **every** `run` and `cleanup` the wrapper asks the cloud who the profile is
(`aws sts get-caller-identity` through the dedicated profile) and refuses, exit 5, with the reason on
stderr, unless:

* the answered account is **exactly** `stratus_allowed_account_id` (12 digits; the site must set it,
  the role fails validation while it is empty), and
* the profile's region is **exactly** `stratus_allowed_region`.

A failing or unparsable answer is a refusal, never a pass. The environment handed to the CLIs
carries one profile, one region and the credential file paths and **no other AWS variable**, and the
instance-role fallback is switched off, so neither a stray key in the caller's shell nor a role
attached to the guest can widen the scope. The guard is checked by tests with a fake `aws` on `PATH`.

## The allowlist

`stratus_allowed_techniques` is a list of technique ids (`aws.<tactic>.<technique>`). **Empty by
default: nothing is runnable.** `run` and `cleanup` of any other id exit 3 before the guard or the CLI
is touched; an id of another shape exits 2. The list is rendered into `stratus.json`, so changing it
is a converge, reviewed like any other change.

## What `run` does

1. the allowlist, then the guard, then a lock (one run at a time);
2. `stratus warmup <technique>`, then `stratus detonate <technique>`, each with a timeout;
3. in a `finally` that also covers SIGTERM and SIGINT: `stratus cleanup <technique>`, shielded from a
   second signal. **Cleanup runs even when the run failed, timed out or was killed.**
4. one result record is written.

Exit codes: 0 done; 1 the run failed (cleanup still ran); 2 usage or settings error; 3 not on the
allowlist; 4 the run was fine but **cleanup failed**; 5 the guard refused; 6 locked; 7 the CLI's status
could not be read.

## The results record

One JSON file per run or cleanup in `<data root>/results/`, mode 0600, named
`<start UTC>-<technique>.json`:

```json
{
  "schema": "hnx-stratus-result/1",
  "technique": "aws.example.technique",
  "account": "123456789012",
  "region": "us-east-1",
  "started_utc": "2026-01-01T03:00:00Z",
  "ended_utc": "2026-01-01T03:04:10Z",
  "outcome": "succeeded",
  "cleanup_outcome": "ok",
  "detail": ""
}
```

`outcome` is `succeeded`, `failed`, `timeout`, `interrupted` or `not-run` (an operator `cleanup`);
`cleanup_outcome` is `ok`, `failed`, `timeout` or `not-run`. No credential and no CLI output is ever
in a record. The records are the module's one dataset: the `export` hook copies them to
`<data root>/export/<stamp>/` (built beside and renamed into place), `backup` takes the data root, and
`restore` puts exported records back, refusing any file whose schema is not `hnx-stratus-result/1`
and never overwriting an existing record. Whether a detection fired is judged in the SIEM, by the
operator, against these start and end times.

## Secrets it needs

One: `secret:stratus/aws-credentials` (`stratus_login_ref`), one line,
`<access key id>:<secret access key>`, for a principal in the lab-owned validation account. The
principal needs permission to create and remove what the chosen techniques create, so scope it to the
validation account alone (never an account that holds real workloads). The form is checked in
readiness, before anything is written. Rotating the key is a new secret value and a converge.

## Egress

Install and upgrade fetch the release archive from `stratus_release_repository`. The first warm-up of
a technique also makes the CLI download its own Terraform copy and the AWS provider (the CLI does this
itself; nothing in this role can turn it off). A run's own calls go to the cloud provider's API
endpoints (`amazonaws.com`). The manifest declares `internet` and the site must grant it; the site's
firewall should narrow the guest to those hosts.

## Upgrade, health and remove

* **Upgrade:** raise `stratus_version` **and** `stratus_sha256` (both architectures) and converge.
  The upgrade hook validates both, the records are exported first, the new archive is refused unless its
  sha256 matches, and it is unpacked beside the old one.
* **Health:** the wrapper, settings, credential file (0600, the service user's) and CLI are present, the
  CLI reports the pinned version, and `hnx-stratus status --check-clean` finds nothing standing. Health
  never calls the cloud.
* **Remove:** **refuses while any technique is not cleaned up** (`status --check-clean`), naming what is
  standing. Then it exports the records and removes the wrapper, settings, CLI configuration and
  credential files. **Kept:** the secret in the store (revoking the key there is the operator's), the
  data root with the records and the CLI's working state, and the unpacked releases.

## Placement

The host role declares `exposure: isolated`: the loader refuses the selection unless the guest it lands
on is marked isolated by the site, which places it in its validation zone. The module picks no network,
address or VM id.
