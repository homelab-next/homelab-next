

https://github.com/user-attachments/assets/a24707d5-a1b3-4cff-ac90-1721acf001be





<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/banner-dark.svg">
  <img src="docs/brand/banner-light.svg" alt="homelab-next: contracts, libraries and conformance tests for a swappable homelab" width="100%">
</picture>

# HomelabNext

A modular, swappable security-and-AI platform for a homelab. Every capability (query, inference,
notifications, cases and so on) sits behind a contract, so one component can be replaced by a DNS
flip and an adapter instead of a rewrite.

HomelabNext is **contracts, libraries and conformance tests**, not a product: JSON Schemas, a
service registry and generators, small client libraries with in-memory fakes, a conformance harness
for 18 capabilities, a role interface for Ansible, detections as code, and a swap kit. Provider and
feature modules turn the contracts into running services. It is pre-alpha: expect breaking changes,
and see [docs/checklist.md](docs/checklist.md) for what is proven and what still needs a real server.
To set up your own lab, use an AI coding agent: [docs/ai-assisted-setup.md](docs/ai-assisted-setup.md).

What the project is, why it is built this way and what it covers: [OVERVIEW.md](OVERVIEW.md).
https://github.com/user-attachments/assets/4353d574-29fc-41c7-a244-f30e8a842c76

## Loops

https://github.com/user-attachments/assets/d976a8c5-6e4d-466b-ab2e-f5f063265cd3

## Defense in Depth

https://github.com/user-attachments/assets/6319a3df-791e-4f31-9a60-a3afd815573d

## Quick start

Python 3.11 or newer.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
make precheck                         # every static gate in parallel; run before every push
make check                            # the full suite CI runs
hnx --help                            # the command line
hnx registry validate examples/services.yml
hnx conform list                      # the capabilities and their suites
hnx conform run lake-query --target fake
hnx swap plan                         # the nine-step swap procedure, its gates and evidence
```

With Docker, `make lab-up` starts the lab-in-a-box (real containers for the capability seams, on
loopback only), `make lab-smoke` checks it end to end and `make lab-down` removes it. Installing
from a release wheel and the lab-in-a-box detail are in
[docs/getting-started.md](docs/getting-started.md).

## How it is organised

* **Contracts**: [schemas/](schemas/) hold the JSON Schemas; [docs/interfaces.md](docs/interfaces.md)
  indexes the contracts and who owns them; [docs/capabilities/](docs/capabilities/README.md) has one
  page per capability.
* **Modules**: [modules/](modules/README.md) are provider and feature modules, each a manifest,
  Ansible roles and its own README ([docs/modules.md](docs/modules.md)).
* **Overlay**: a real lab keeps its private data (addresses, credentials, module selection) in a
  separate overlay repository that the same commands read; this tree stays synthetic
  ([docs/private-overlay.md](docs/private-overlay.md), skeleton in `examples/private-overlay/`).
* **Registers and checks**: lessons, runbooks and invariants as records with generated pages
  ([docs/registers.md](docs/registers.md)); `make check` runs the gates, the leak scan and the
  conformance coverage check.
* **The CLI**: `hnx` ([homelabnext/](homelabnext/)) validates and renders the registry, site and
  guest models, and runs conformance suites, swaps, detections and registers.
* **Conformance and swaps**: [docs/conformance.md](docs/conformance.md), [docs/swap.md](docs/swap.md);
  decisions are recorded in [docs/adr/](docs/adr/README.md).

## Modules

[modules/README.md](modules/README.md) lists every module with a one-line purpose and a link to its
README. The groups:

* Data and query: object store, lake catalog, query engine, lake writer, graph store, dataflow.
* Detection and response: SIEM, log pipeline, network sensors, alert intake, cases, automation.
* Threat intelligence and analysis: intel platform, enrichment, file-analysis sandboxes, research.
* Self-assessment (lab-internal): adversary emulation, cloud-attack validation, posture audits, scanning.
* Models and agents: LLM gateway, inference servers, chat, orchestration, agent runtime, voice.
* Platform and operations: edge proxy, identity, DNS, tunnel, metrics, notifications, CI, forge.
* Home services: documents, media.

## Documentation

* [docs/README.md](docs/README.md): the map of all documentation (also usable as an Obsidian vault).
* [docs/getting-started.md](docs/getting-started.md): installing, the lab-in-a-box, the repository map.
* [docs/ai-assisted-setup.md](docs/ai-assisted-setup.md): setting up a lab with an AI coding agent.
* [docs/explorer/intel-cycle.html](docs/explorer/intel-cycle.html): Intel cycle explorer: an interactive map of where each repo sits in the intel cycle and the loops that spin off it. Download the file and open it in a browser; GitHub shows it as source.
* [docs/architecture.md](docs/architecture.md), [docs/glossary.md](docs/glossary.md) and
  [docs/terms.md](docs/terms.md). Scope: auditing and assessment here means internal assessment of
  your own lab, never of other people's systems.

## Part of a family

HomelabNext is the base: contracts, libraries and conformance tests for the lab itself. Beside it
sit sibling repositories under [github.com/homelab-next](https://github.com/homelab-next), separate
projects and not part of this tree: [HUB](https://github.com/homelab-next/HUB) is the family's
orchestrator (the shared phase-document contract, the registry of modules, the case folder and the
loop runner); [CASE](https://github.com/homelab-next/CASE) is an analyst workbench with a browser
page, where agents plan and run queries and you approve at the gates;
[PATH](https://github.com/homelab-next/PATH) finds routes between the data you have and the answers
you want. HUB's `docs/family.md` lists every repository and what to copy for which job.

## Contributing

Sign off every commit (`git commit -s`), keep examples synthetic (`example.internal`,
`192.0.2.0/24`; `make leak-scan` enforces it) and run `make precheck` before a push
(`tools/install-prepush-hook.sh` installs it as a pre-push hook). Details in
[CONTRIBUTING.md](CONTRIBUTING.md); also [SECURITY.md](SECURITY.md),
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) and [CHANGELOG.md](CHANGELOG.md).

66 architecture decision records live in [docs/adr/](docs/adr/README.md).

## Licence

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
