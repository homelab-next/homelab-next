---
summary: 'Getting started in detail: installing from a checkout or a release wheel, the lab-in-a-box compose environment, and a map of the repository tree.'
summary_of: outline:sha256:4fb5c698207ce7d5
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Getting started

The README has the short quick start. This page holds the detail that does not belong on one
screen. To set up a real lab, start from [ai-assisted-setup.md](ai-assisted-setup.md).

## Install

Python 3.11 or newer. The core install has no dependencies; the `dev` extra adds PyYAML,
jsonschema, pytest and ruff, and the `lake` extra adds DuckDB, PyArrow and PyIceberg (without it the
lake tests skip and `hnx` still runs). The full list of extras is in `pyproject.toml`.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

`make precheck` runs every static gate in parallel and is CI's first job; `make check` runs the
whole suite, and `make conform` runs every capability suite on its own. Both need `ruff` importable
as a module; pass `RUFF=/path/to/ruff` if yours lives elsewhere. `tools/install-prepush-hook.sh`
installs `make precheck` as a git pre-push hook.

### From a release wheel

A wheel is attached to each [GitHub release](https://github.com/homelab-next/homelab-next/releases)
(`pip install ./homelabnext-<version>-py3-none-any.whl`). A wheel or sdist is self-contained: it
carries the schemas, the shipped profiles and a minimal example lab (`examples/minimal/`), so
`hnx site validate`, `hnx guests validate`, `hnx registry validate`, `hnx custom list` and
`hnx swap plan` work without a checkout. The conformance suites, `compose/` and `tools/` stay in
the source tree: from a wheel, `hnx conform list` names the capabilities and says no suite is
installed. An editable install reads the same directories from the checkout instead.

Every lookup goes through `homelabnext/paths.py`: an explicit override (`HNX_SCHEMAS_DIR`,
`HNX_PROFILES_DIR`, `HNX_EXAMPLES_DIR`, or `HNX_DATA_DIR` for all three), then the packaged copy,
then the source tree; a miss prints every place that was tried. The top-level `schemas/`,
`profiles/` and `examples/` stay the single source of truth
([ADR-0028](adr/0028-veritas-single-source-of-truth.md)); the build copies them into the wheel and a
test fails if the copy ever differs.

## The lab-in-a-box

A laptop-sized reference environment of real containers for the capability seams (object store,
Iceberg REST catalog with Postgres, a single-node query engine, an event bus, secrets in dev mode,
notifications) plus the project's own fakes (an OpenAI-compatible inference server and a case
system). It needs Docker with the compose plugin and about 2 GB of free RAM; every credential in it is
a throwaway placeholder from `compose/lab-in-a-box/.env.example`.

```bash
pip install -e ".[dev,core,nats]"   # the events suite needs the NATS client
make lab-up       # build the fakes, start everything, wait until every healthcheck passes
make lab-smoke    # up, check each service end to end, run `hnx conform` if present, tear down (the nightly and CI add `--require-conformance`; a busy published port refuses the start, exit 5)
make lab-broker   # only the broker end to end: broker, hub and edge containers, the scenario, down
make lab-down     # remove the stack and its volumes
```

Inside the compose network each service answers on its registry alias, for example
`lake-query.svc.example.internal`; from your machine the ports are published on loopback only. The
stack has no authentication and OpenBao runs in dev mode with a known root token, so `make lab-up`
and `smoke.sh` refuse a non-loopback `LAB_BIND` unless `LAB_I_UNDERSTAND_UNAUTHENTICATED=1` is set
and every credential has been changed. `smoke.sh` writes `build/lab-smoke/report.json`; the same
script runs in the scheduled `nightly` workflow, which never blocks a pull request. Without Docker,
`pytest tests/compose` still validates the compose contract (healthchecks, pinned images, memory
budget) and skips the parts that need a daemon.

## Repository map

| Path | What is there |
|---|---|
| `homelabnext/` | the Python package and the `hnx` command line (`cli.py`) |
| `schemas/` | JSON Schemas with examples, negative cases and frozen baselines |
| `examples/` | the synthetic lab: `services.yml` registry, registers, `examples/minimal/`, `examples/private-overlay/` |
| `conformance/`, `capabilities.yml` | the capability suites and the list of capabilities ([conformance.md](conformance.md)) |
| `modules/` | provider and feature modules ([index](../modules/README.md)) |
| `ansible/` | the role interface, example roles, playbooks and inventory |
| `detections/` | Sigma-subset rules, fixtures and the ATT&CK map |
| `profiles/` | optional customization profiles, inert until enabled ([customization.md](customization.md)) |
| `compose/` | the lab-in-a-box (not shipped in the wheel) |
| `orchestrator/` | the Go module behind the gateway and the controller ([gateway.md](gateway.md)) |
| `tools/` | gates run by `make check` |
| `tests/` | unit tests, golden files, negative fixtures, integration tests |
| `changelog.d/` | one fragment per change, compiled into `CHANGELOG.md` |

Reference pages: [interfaces.md](interfaces.md) (contracts and who owns them),
[checklist.md](checklist.md) (what is done and what needs a server), [swap.md](swap.md),
[agent.md](agent.md), [projects.md](projects.md), [network-model.md](network-model.md) and
[compute-model.md](compute-model.md).
