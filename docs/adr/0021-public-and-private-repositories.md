---
summary: A real lab lives in a private overlay read through existing lookups; credentials only in OpenBao; deploys are dispatched by hand.
summary_of: outline:sha256:77a9faa558b5ac46
build: built
---
# ADR-0021: Public and private repositories

- **Status:** accepted (by the operator, 2026-12-08; decisions 1 to 7 are in, here and in the
  overlay template; a lab's real SOPS recipients and sealed files are an overlay step not taken yet)
- **Date:** 2026-10-21
- **Related:** ADR-0011 (extended), ADR-0002, ADR-0016 decision 7, `docs/private-overlay.md`,
  `examples/private-overlay/`, `tools/private_leak_check.py`, `homelabnext/sops.py`
- **Amended:** 2026-11-07 by ADR-0046 (decisions 6 and 7): decision 5's "a writer can dispatch" no
  longer holds for the agents' writer, a GitHub App that cannot dispatch; only the operator starts
  a deploy. Decision 7's pin is the tracked file `locks/hnx-ref`
- **Amended-by:** ADR-0046

## Context

ADR-0011 split what is public from what stays private but left open where the private half
lives, how hnx reads it, where credentials are kept and how a deploy reaches the lab. With a real
server coming, those answers decide whether one leaked clone, one log or one runner exposes the
lab. Until now a deploy ran from the operator's workstation, which also held the keys, so the
workstation was both a single point of failure (F-16) and the place where every secret met.

## Decision

1. **Two repositories.** The public homelab-next holds code, schemas, fictional examples and CI
   only: it never carries a deploy, a secret or a self-hosted runner. A private **overlay**
   repository holds one lab: site, registry, guests, registers, strategy, customizations and
   inventory in plain text under the repository's access control, plus its deploy workflow.
   `examples/private-overlay/` is its fictional skeleton.
2. **hnx reads the overlay through the lookups it already has**: explicit paths,
   `HNX_EXAMPLES_DIR` / `HNX_DATA_DIR` (`homelabnext/paths.py`), `HNX_CUSTOMIZATIONS_DIR`. The
   overlay never carries `schemas/` or `profiles/`: those come from the pinned public commit.
3. **Credentials are never in git, encrypted or not.** Git names them (`secret:<name>`); OpenBao
   holds the values; they reach a run as `HNX_SECRET_<NAME>` (the `hnx_secret` lookup). A file
   that must be confidential but is not a credential is encrypted per file: SOPS with age (the
   default: per-value diffs, several recipients) or ansible-vault (inventory `vault.yml`). The
   site, registry, guest and customization readers decrypt SOPS files in memory through the
   optional `sops` binary and refuse to read ciphertext as data.
4. **Keys stay offline.** OpenBao unseal keys, the initial root token and the operator's age
   identity live in a password manager and on paper, never in a repository or an Actions secret.
5. **Deploys run without the workstation**: a GitHub Actions workflow in the private repository,
   started by hand (`workflow_dispatch` is the approval step: required reviewers on a private
   repository need GitHub Enterprise) on `main` only, through an Environment whose
   deployment-branch policy admits `main` alone and which holds the deploy's AppRole `secret_id`,
   age identity and SSH key; role credentials and the vault password are read from OpenBao by name,
   one revoked token per lookup (every reference that lookup names). It reaches the lab either by
   joining the tailnet as an ephemeral `tag:ci-deploy` node through workload identity federation (no
   Tailscale secret; SSH to the deploy zones and the declared OpenBao port only) or through an
   ephemeral, just-in-time self-hosted runner inside the lab, registered to the private repository
   alone, whose job-started hook refuses every job but `deploy.yml` dispatched on `main` (runner
   labels do not restrict which workflow a runner accepts). CODEOWNERS plus a required approving review on
   `main` gate what a dispatch deploys, because a writer can dispatch and a pull request runs its
   own `checks.yml`. Action pins are full commit SHAs; no
   `pull_request_target`; no expression expands a secret inside a `run:` script.
6. **Both halves are checked.** `tools/private_leak_check.py private` (the overlay's CI) fails on
   a credential value in plain text, a sealed file (everything under `lab/sealed/`, pinned in the
   tool rather than read from the overlay's own `.sops.yaml`, plus what the marker or a rule adds)
   that is not SOPS-encrypted throughout, a `.sops.yaml` that narrows that set, a vault file that is
   not the bare envelope, a file it could not scan, or a committed key; `tools/private_leak_check.py public` (this repository's
   `make check` and CI) fails if any part of an overlay, any SOPS ciphertext or any key is
   committed here. `tools/leak_scan.py` also flags an age identity.
7. **The public commit the overlay runs is a tracked pin.** `HNX_REF`, the full homelab-next
   commit SHA the overlay's checks and deploy check out into `hnx/`, is the file
   `locks/hnx-ref` in the overlay, under CODEOWNERS, never an Actions variable: it changes only
   through a reviewed pull request, and what was deployed when is that file's history. Both
   workflows refuse it unless it is one full SHA **on homelab-next's `main`** (`git merge-base
   --is-ancestor` against a freshly fetched `main`, before anything from `hnx/` is installed or
   run), because GitHub serves any commit of the fork network, an unmerged pull request's
   included, under the parent repository's name.

## Consequences

- A leaked private clone exposes the lab's layout but no credential, sealed value or deploy
  right; a leaked log exposes nothing secret. A writer's account, by contrast, can dispatch a
  deploy of `main`, which is why review on `main` matters once there is more than one writer.
- The deploy still holds standing credentials (its SSH key, its age identity, the AppRole
  `secret_id`): a runner compromised during a deploy can keep using them until they are rotated.
  Short-lived SSH certificates from an OpenBao SSH CA are the target that removes the SSH key;
  `docs/private-overlay.md` "Threat model" lists what remains.
- The workstation is no longer needed to deploy, and no longer holds the keys a deploy uses.
- The operator maintains an Environment, an OpenBao AppRole, a Tailscale tag, its ACL and a
  federated identity (or a runner provisioner and template), and the rotation routine in
  `docs/private-overlay.md`.
- The deploy pins a homelab-next commit (`locks/hnx-ref`, decision 7), so a public change reaches
  the lab only once it is merged to homelab-next's `main` and the overlay moves that pin, through
  its own reviewed pull request.
- The deploy tag's tailnet access is site data (`tailnet.deploy`, site 1.2): the Tailscale policy
  generator emits `tag:ci-deploy`, its SSH rule and policy tests, and refuses a wildcard
  destination or a port beyond SSH without a stated reason.

## Alternatives

One private repository with everything (code included): forfeits public review and reuse, the
reason for ADR-0011. Secrets encrypted in git as the main store: every clone carries them forever
and rotation cannot recall old commits. Deploying from the workstation: the fleet then depends on
the laptop (F-16). A self-hosted runner on the public repository: any fork's pull request could
run code inside the lab. A signed homelab-next release tag as the proof that `HNX_REF` is safe
to run (decision 7): ancestry on `main` was chosen instead, because it needs no signing-key
management and also covers a pin between releases.
