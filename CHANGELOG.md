# Changelog

All notable changes are recorded here, following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Semantic Versioning](https://semver.org/). The release workflow refuses a tag whose version
has no section below.

## [Unreleased]

## [0.2.0] - 2026-12-29

Every change note of this release is kept word for word in three pages: [Added, part 1](docs/changelog/0.2.0-added-and-changed.md), [Added, part 2, and Changed](docs/changelog/0.2.0-added-and-changed-2.md) and [Fixed, Security, Breaking and Removed](docs/changelog/0.2.0-fixed-security-breaking.md).

### Breaking

0.1.0 held only the skeleton. These matter to a site that followed `main` since then.

- Gateway: `master_key` is now `admin_key` with no alias; seed the new secret rule, then write it in the spec and deploy. [Gateway](modules/gateway/README.md)
- Gateway: LiteLLM rendering, `gateway provision`, the Bifrost adapter and the LiteLLM turn source are removed; render our own gateway and delete `litellm/`, `bifrost/` and any `bifrost:` block. [Gateway](docs/gateway.md)
- `model_serving` 2.0 drops three vLLM args and `tokenizer-mode: slow`; `model_store` takes only listed, hashed files, so list or remove anything else in a promoted export. [Model serving](docs/model-serving.md)
- StackStorm moves MongoDB from 4.4 to 7.0; an installed site's install stops until the upgrade playbook has run, or keep the 4.4 pin. [StackStorm](modules/stackstorm/README.md)
- Trino maintenance needs `trino_maintenance_acknowledged_restore` and two new access rules; Prometheus requires `prometheus_network_subnet` and a firewall rule for it. [Trino](modules/trino/README.md)
- Upgrades to do: add `hnx_sudo` to the overlay's `ansible.cfg`; run systemd 257 or later for `agent-watch`, `honeypot`, `status_hub` and `cti-pipeline`; set `cape_default_network_off: false` to keep libvirt's network. [Private overlay](docs/private-overlay.md)
- Overlay template: `HNX_REF` is now the file `locks/hnx-ref`, holding a full SHA on homelab-next `main`; delete the variable and take the new workflows. [Private overlay](docs/private-overlay.md)
- Registry: refused now are a public route without auth, `auth: mtls` on it, two listeners on one port, `tls: mtls` without `edge_tls`, YAML aliases or over 4 MiB; `registry-hosts` no longer writes `role`. [Registry rows](docs/modules/registry-rows.md)
- Site, guests and DNS: static records and resolver zones under the alias zone are refused; a guest's capability must match its registry rows; a gateway backend named by a primary alias must pass its zone checks. [ADR-0039](docs/adr/0039-one-primary-per-capability.md)
- Guests: a cloud-init guest with sudo or packages needs `cloudinit_user_data`; a keys file takes only single-line public keys and every named key must exist. [Compute model](docs/compute-model.md)
- Modules: a `vm` or `lxc` host gets no image cap; two site hosts may not share a guest; data on a non-ZFS guest must move first; unknown decommission planes are refused. [Applying modules](docs/modules/apply.md)
- Model clients send keys over plain `http` only to loopback unless allowed; event times must be RFC 3339; the forwarder keeps 401/403/404/421 as `pending`; golden `expect` blocks are type-checked. [Events](docs/events.md)
- Events bus: each client has its own account and uses `JS.<account>.API`; deploy clients first, provision durables, keep `start_seq` declared, limit the admin user to the listed calls, rename clashing streams. [Events](docs/events.md)
- Sign-in: the realm asks for a passkey, not OTP, so each person enrols again; a custom edge must copy `X-Auth-Request-Preferred-Username`; `hnx ssh-ca` takes only that claim. [ADR-0034](docs/adr/0034-single-sign-on-oidc-idp-behind-a-neutral-contract.md)
- Lake readers need a password: pass `credential=` for any query endpoint off loopback, and set up per-reader passwords and the new `lake-access.json`. [ADR-0033](docs/adr/0033-data-carries-tlp-every-reader-has-a-ceiling.md)
- Listeners: the status hub off loopback needs TLS or `--plain-http` and trusted proxies; webhook, enrichment, context, controller and StackStorm fronts bind loopback unless an overlay address is named. [Modules](docs/modules.md)
- Controller: `api_auth` is on by default; the adapter and broker target are now `orchestrator`; re-render orchestrator MCP catalogs; `controller check` refuses a `backend_affinity` no backend meets. [Controller](docs/orchestration-controller.md)
- Broker: each actor is limited to 60 calls a minute, and run folders older than 30 days and audit records older than 400 days are deleted unless the manifest says otherwise. [Broker](docs/broker.md)
- Agents: an acting MCP server must be the broker's front or a reviewed direct exception; `input` sections cannot be `stable`; a handoff cannot go to a lower TLP ceiling. [Agents](docs/agent.md)
- Agent memory: `MemoryStore` writes need the pack they ran on, reads return `{entries, withheld}`, and a `MemoryBackend` needs new deny-list methods and `deny_path`. [Agent memory](docs/agent.md#agent-memory-m-09)
- Records decider: notes are copied, not renamed; `inbox/` and `decided/` share one mount; agents read `decided/` by group; links are refused. [ADR-0010](docs/adr/0010-records-lifecycle-as-an-api.md)
- `open_webui` turns off tools and Functions and allow-lists extra env; `trivy` installs a pinned release file; `compose_app` and `wazuh_agent` health need new variables; `config_leak_scan` scans ignored files. [Modules](modules/README.md)
- Checks now fail that passed: `invariants run --notify-cmd` needs `--notify-ceiling`; `lynis` health fails on a failed audit; workflow packs may cite only known `det:` ids. [Detections](docs/detections.md)
- Lab-in-a-box: PostgreSQL 18, Uptime Kuma 2, Prometheus 3, Trino 484, Garage 2 and our own gateway with new `LAB_GATEWAY_*` keys; recreate or migrate volumes. OpenFGA is gone. [Getting started](docs/getting-started.md)
- Update order: install a new controller, runtime or hub before the settings, packs and senders that use its new fields; old builds refuse them. Jobs that submit must say `routine`. [Controller](docs/orchestration-controller.md)
- A site's own modules must declare `state`, keep to their own storage and containers, name criterion commands as module scripts, and give scheduled criteria a positive control. [Modules](docs/modules.md)
- Every guest and host needs a backup policy or a reasoned `none`; `modules replace` or `remove` needs `export_destinations`, and S3, OpenBao and DNS adapters need `export_ceiling`. [Replacing a module](docs/modules/replace.md)
- Placements must fit container memory limits and a host marked `isolated` must filter outbound traffic; Keycloak, Jellyfin and RabbitMQ upgrades need a backup first. [Modules](docs/modules.md)
- Broker: declare each exec handler in `broker_handler_units`; `checks.run` no longer returns container logs; vault proposals need the three access, delete and reach answers. [Broker](docs/broker.md)
- Renames to carry over: the `agent-facts` account is `hnx-facts`; add `modules/suricata/roles` to `roles_path`; re-render MCP homes, one per profile; move the Prowler findings source to its new path. [Modules](docs/modules.md)
- New settings before the next deploy: the context judge's fitted and served models, the `ntfy` public name and subscriber secrets, and a larger context for llama.cpp decision mode. [Module list](modules/README.md)
- Now required or refused: allowed syslog senders in `vector`, Trino access rules, `--notify-ceiling` with a notify topic, a `mapping` on VM `shared_dirs`, and the SIEM enrolment CA secret. [Modules](docs/modules.md)
- The NIC firewall is on by default, so a guest without one needs a documented exemption; a compiled agent profile's `budget_mode` defaults to `enforce`; unreadable input files now exit 2. [Compute model](docs/compute-model.md)

### Added

- Modules: a manifest and loader for feature and provider modules, with slots, selection, limits, egress, gathering and checks that registry rows match the selection. [Modules](docs/modules.md)
- Modules: remove or replace a module (plan, shadow, switch, roll back), with a decommission check for leftovers and export before removal. [Replacing a module](docs/modules/replace.md)
- Modules, security: malware triage and sandbox (AssemblyLine, CAPE, Ghidra), adversary emulation (Caldera, Atomic Red Team, Stratus), scanners (Greenbone, Trivy, Prowler, RAPTOR) and cases (DFIR-IRIS). [Module list](modules/README.md)
- Modules, data and applications: MISP, IntelOwl, FreshRSS, CTI and research briefs, documents, projects, a forge, context search, media, publishing, a daily brief and ntfy. [Module list](modules/README.md)
- Modules, network and infrastructure: edge proxy, update relay, web search, Suricata, Zeek, UPS shutdown, thermal guard, GPU watchdog, host backup, hardware metrics and alert routing. [Module list](modules/README.md)
- Modules, AI: local model serving with llama.cpp and Strata, speech services, Code Mode on a sandbox host and the PARLEY push-to-talk voice agent. [Model serving](docs/model-serving.md)
- Gateway: this project's own model gateway, with key budgets, TLP admission, prompt refusal and masking, metrics, a fleet stop and the Anthropic Messages protocol. [Gateway](docs/gateway.md)
- Broker: a service that runs allow-listed actions for agents, with approvals by a person, holds, quotas, an audit trail and one system user per handler. [Broker](docs/broker.md)
- Broker: a records lifecycle that replaces a file vault (lanes, holds, recalls, import), a risk score that can hold risky actions, and a stop for the whole fleet. [Broker](docs/broker.md)
- Agents: compiled profiles with reader limits, context packs, sourced and retractable memory, and offline consolidation of memory. [Agents](docs/agent.md)
- Orchestration: the controller is part of this repository, with traces, run budgets and tokens, acceptance checks, runner selection and telemetry. [Controller](docs/orchestration-controller.md)
- Agent runtimes: an agent-runner contract, per-run units and users, a Hermes runtime module, task evaluations and graded memory trials. [Workflows](docs/workflows.md)
- MCP: a server catalog that renders client settings, network servers included, and read-only servers for lake, metrics, DNS, cases, backups, repository, vault, facts and tasking. [MCP](docs/mcp.md)
- Decisions: short model questions with a fallback role, frozen gold sets, sampling audits, and grounding checks on AI answers. [Decisions](docs/decide.md)
- Hub: register pages, approvals, agent board, daily brief, topology, guarded writes such as sending an agent, and an installable phone app. [Status hub](docs/status.md)
- Lake: a lake writer and log pipeline on Vector, more OCSF and `soc` tables, endpoint hunt results, health metrics and optional catalog sign-in. [Lake library](homelabnext/lake/README.md)
- Data labels: TLP labels on events and lake rows, and a declared ceiling for every reader and notification channel. [ADR-0033](docs/adr/0033-data-carries-tlp-every-reader-has-a-ceiling.md)
- Retro-hunt, hunting and risk: old events are re-checked for new indicators, leads become hunt cards, and a risk score lists unusual sign-ins and programs. [Retro-hunt](docs/retro.md)
- Detections: more built-in checks, Sigma bindings, exercises that score the alert, honeytokens, SIEM watch groups, and alerts that start triage agents. [Detections](docs/detections.md)
- Compute and guests: guest baselines, boot order, Proxmox protection and filters, drift checks and a post-deploy lab gate. [Compute model](docs/compute-model.md)
- Recovery: exports from data services, sealed off-host copies, dump checks, restore drills, cold-start and power-cut tests, and end-of-life checks. [Recovery](docs/recovery.md)
- Network: a site network and scope model that renders firewall rules, DNS and zone checks, including restore-only zones and planned range guests. [Network model](docs/network-model.md)
- Secrets and identity: single sign-on through a neutral contract (Keycloak), an OpenBao role, a secrets spec with rotation, SSH certificates, sudo and break-glass accounts. [OpenBao](ansible/roles/openbao/README.md)
- Conformance: versioned capability contracts with a page each, held old versions, a claim matrix and fakes with export and import. [Conformance](docs/conformance.md)
- Invariants and registers: criteria that run per module with positive controls, and design decisions exported with their build status. [Registers](docs/registers.md)
- Tests and CI: a private runner pool with canary boots, `ci-local`, fuzzing, lints for names and tables, and one-file change-log fragments. [Contributing](CONTRIBUTING.md)
- Repository: a private overlay template with its own checks and deploy, records for lessons, runbooks and strategy, a public docs site and a plain-language overview. [Overview](OVERVIEW.md)

### Changed

- Decisions: most architecture records are now accepted, and each accepted one states how much of it is built. [ADR index](docs/adr/README.md)
- Lab-in-a-box: it runs this project's own gateway and runs agents through the agent runner. [LLM gateway](docs/llm-gateway.md)
- Hub: dark by default, with board views, search on register pages, readable proposals and one "Send an agent" press per card. [Status hub](docs/status.md)
- Tests and CI: tests are chosen by changed paths and split into shards by recorded time; `precheck` also checks Go, workflows and changed files' tests. [Contributing](CONTRIBUTING.md)
- Pins: images, engines and Python packages moved to newer releases, among them Keycloak, Jellyfin, RabbitMQ, Trino, llama.cpp, Strata and OpenBao. [Module list](modules/README.md)
- Alerts: several Prometheus alerts need a confirmed trend or a higher share before they page, and planned work can go to a quiet topic. [Prometheus](modules/prometheus/README.md)

### Fixed

- Hub and Approvals: proposal texts and all parameters are shown as written, the page updates in place, and wrong or missing cards and counts are corrected. [Status hub](docs/status.md)
- Orchestration: deploys check the database before switching releases; export, restore, health checks and `--check` no longer fail wrongly; claims are corroborated. [Controller](docs/orchestration-controller.md)
- Gateway: empty streams are retried, upstream refusals are recorded, mid-conversation system messages and `url` tool fields are accepted. [Gateway](docs/gateway.md)
- Backups and restores: copies that miss rows are refused, each dump has its own run record, database containers get time to stop, and restore drills open images safely. [Recovery](docs/recovery.md)
- Lake: batched commits, expired snapshots, rejected-row metrics and one table contract for the pipeline and the writer. [Lake library](homelabnext/lake/README.md)
- Sandbox and sensors: CAPE and AssemblyLine first-run faults, Suricata rule refresh, ClamAV reports, Trivy installs and SIEM file watch patterns are mended. [Module list](modules/README.md)
- Roles: `--check` runs read real state, second runs and upgrades succeed, and tasks run as root refuse planted links. [Role interface](docs/role-interface.md)
- Secrets screening: the credential mask and leak scan miss less, flag less prose and no longer take quadratic time. [Log pipeline](docs/log-pipeline.md)
- Threat intelligence and hunting: retro-hunt reads feeds in bounded slices and resumes, and research citations and tags are judged from the report. [Retro-hunt](docs/retro.md)
- Conformance and tests: many timing and environment faults that made suites flaky or pass wrongly are fixed. [Conformance](docs/conformance.md)

### Security

- Broker and approvals: actors act only through the broker; unknown argument values are redacted from audit; approvals expire and replays are refused; approvers come from an allowlist; calls, writes and pending work have quotas. [Broker](docs/broker.md)
- Agents: consumers take only verified profiles; context packs stop untrusted text forging stable sections; handoffs cannot pass to a lower TLP ceiling; readers with shell or egress grants are refused. [Agents](docs/agent.md)
- Secret screening: the shared screener redacts more credential shapes and resists look-alike characters; MCP catalog checks refuse credentials in server URLs and command arguments. [MCP catalog](docs/mcp-catalog.md)
- Secrets stay off command lines, logs and process environments across many roles, and units that share an account see only their own. Rotate what older runs exposed. [Upgrade notes](docs/changelog/0.2.0-fixed-security-breaking.md)
- Command lines are masked before the log pipeline stores a row, and agent audit events have credentials replaced by typed labels. [Log pipeline](docs/log-pipeline.md)
- Sign-in: the generated realm requires a second factor on every sign-in path; the edge admits only the service's groups and strips client identity headers; a public route without auth is refused. [ADR-0034](docs/adr/0034-single-sign-on-oidc-idp-behind-a-neutral-contract.md)
- `compose_app` binds only allow-listed host paths, stops compose interpolation reaching mounts, and refuses root users however spelled. [Role interface](docs/role-interface.md)
- Network: one-way zones can no longer be reached or query a resolver; internet egress excludes DNS and lab addresses; plain-HTTP services bind loopback by default. [Modules](docs/modules.md)
- Events and telemetry: `tls://` handshakes first; the bus gives each client its own account and no right to create consumers or update streams. [Events](docs/events.md)
- Data labels: event rows take their label from the trusted envelope; carried TLP tags and TLPRED-style markers are honoured. [Log pipeline](docs/log-pipeline.md)
- CI and release: CodeQL findings fail the build; the release signs only commits on the default branch; the private-leak and regression-test gates cannot be switched off by the change they check. [Contributing](CONTRIBUTING.md)
- Private overlay template: CODEOWNERS covers every path, and the homelab-next commit a deploy runs is a reviewed file on `main`. [Private overlay](docs/private-overlay.md)
- Updated images and pins for published flaws (MISP, Zeek, FreshRSS, Tdarr, IntelOwl and others); several modules can run an own image with a fixed library. Back up before upgrading. [Modules](modules/README.md)

## [0.1.0] - 2026-10-15

### Added

- Repository skeleton: licence and policy files, CI, pre-commit configuration, Makefile.
- Architecture decision log with twelve ADRs (`docs/adr/`).
- Interface index for parallel work (`docs/interfaces.md`) and glossary.
- Generic public-repo leak scanner (`tools/leak_scan.py`) with fixture tests.
