<!-- SPDX-License-Identifier: Apache-2.0 -->
# Modules

Each directory here is one module: a `module.yml` manifest, Ansible roles and playbooks, and a
`README.md` that is that module's operator documentation. A provider module fills one capability
slot with one product; a feature module adds behaviour on top of the slots. How the manifest is
shaped and what `hnx modules check` verifies is in [docs/modules.md](../docs/modules.md); the slot
registry is [docs/modules/slots.md](../docs/modules/slots.md).

`tools/tests/test_doc_facts.py` fails if a module directory is missing from this list.

## Data, storage and query

| Module | What it does |
|---|---|
| <a href="https://garagehq.deuxfleurs.fr"><img src="garage/logo/icon.svg" alt="Garage logo" height="20"></a> [garage](garage/README.md) | object store (S3 API), single node |
| <a href="https://iceberg.apache.org"><img src="iceberg-rest/logo/logo.svg" alt="Apache Iceberg logo" height="20"></a> [iceberg-rest](iceberg-rest/README.md) | lake catalog: Apache Iceberg REST server |
| <a href="https://docs.lakekeeper.io"><img src="lakekeeper/logo/icon.svg" alt="Lakekeeper logo" height="20"></a> [lakekeeper](lakekeeper/README.md) | lake catalog: Lakekeeper over PostgreSQL |
| [trino](trino/README.md) | lake query engine, single node |
| [lake-writer](lake-writer/README.md) | commits staged OCSF batches to the lake tables |
| [lake-mcp](lake-mcp/README.md) | read-only MCP server over the lake query slot |
| <a href="https://github.com/vertexproject/synapse"><img src="synapse-cortex/logo/icon.svg" alt="Synapse (The Vertex Project) logo" height="20"></a> [synapse-cortex](synapse-cortex/README.md) | graph store |
| <a href="https://nifi.apache.org"><img src="nifi/logo/icon.svg" alt="Apache NiFi logo" height="20"></a> [nifi](nifi/README.md) | dataflow engine |
| [context](context/README.md) | hybrid search index over the site's git sources, for agents |

## Detection, SIEM and sensors

| Module | What it does |
|---|---|
| <a href="https://wazuh.com"><img src="wazuh/logo/logo.png" alt="Wazuh logo" height="20"></a> [wazuh](wazuh/README.md) | SIEM source and hot index (manager, indexer, dashboard) |
| [vector](vector/README.md) | log pipeline aggregator and enrichment sidecar |
| [suricata](suricata/README.md) | network sensor (IDS) on a capture host |
| [zeek](zeek/README.md) | network sensor (traffic logs), one container per capture interface |
| [alert-intake](alert-intake/README.md) | turns SIEM alerts into deduplicated alert records |
| [audit-trail](audit-trail/README.md) | AI-agent audit events with ATT&CK tags into the lake |
| [source-census](source-census/README.md) | flags log sources that went silent |
| [honeypot](honeypot/README.md) | ingests honeypot events and writes a daily intel report |
| <a href="https://docs.velociraptor.app"><img src="velociraptor/logo/logo.svg" alt="Velociraptor logo" height="20"></a> [velociraptor](velociraptor/README.md) | endpoint forensics |
| <a href="https://docs.dfir-iris.org"><img src="dfir-iris/logo/icon.png" alt="DFIR-IRIS logo" height="20"></a> [dfir-iris](dfir-iris/README.md) | case management |
| <a href="https://stackstorm.com"><img src="stackstorm/logo/logo.svg" alt="StackStorm logo" height="20"></a> [stackstorm](stackstorm/README.md) | automation and response engine |

## Threat intelligence and analysis

| Module | What it does |
|---|---|
| <a href="https://www.misp-project.org"><img src="misp/logo/icon.png" alt="MISP logo" height="20"></a> [misp](misp/README.md) | threat-intelligence platform |
| <a href="https://github.com/intelowlproject/IntelOwl"><img src="intelowl/logo/logo.png" alt="IntelOwl logo" height="20"></a> [intelowl](intelowl/README.md) | observable enrichment |
| [intel-ingest](intel-ingest/README.md) | daily job writing threat-intel indicators as graph nodes |
| [cti-pipeline](cti-pipeline/README.md) | site-built threat-intelligence app run as orchestrated jobs |
| <a href="https://github.com/CybercentreCanada/assemblyline"><img src="assemblyline/logo/logo.svg" alt="Assemblyline logo" height="20"></a> [assemblyline](assemblyline/README.md) | file analysis pipeline for self-audit |
| <a href="https://github.com/kevoreilly/CAPEv2"><img src="cape/logo/icon.png" alt="CAPEv2 logo" height="20"></a> [cape](cape/README.md) | dynamic-analysis sandbox for that pipeline |
| <a href="https://github.com/NationalSecurityAgency/ghidra"><img src="ghidra/logo/icon.png" alt="Ghidra logo" height="20"></a> [ghidra](ghidra/README.md) | static-analysis stage for that pipeline |
| <a href="https://freshrss.org"><img src="freshrss/logo/icon.svg" alt="FreshRSS logo" height="20"></a> [freshrss](freshrss/README.md) | feed reader |
| [research](research/README.md) | local deep-research assistant |
| <a href="https://docs.searxng.org"><img src="searxng/logo/icon.svg" alt="SearXNG logo" height="20"></a> [searxng](searxng/README.md) | metasearch service |

## Self-assessment and validation (lab-internal)

| Module | What it does |
|---|---|
| [caldera](caldera/README.md) | adversary-emulation server |
| [stratus](stratus/README.md) | cloud attack-technique validation |
| [raptor](raptor/README.md) | self-assessment framework |
| <a href="https://github.com/prowler-cloud/prowler"><img src="prowler/logo/logo.png" alt="Prowler logo" height="20"></a> [prowler](prowler/README.md) | weekly read-only cloud-posture audit |
| <a href="https://greenbone.github.io/docs/latest"><img src="vulnerability-scanner/logo/logo.svg" alt="Greenbone Community Edition (OpenVAS) logo" height="20"></a> [vulnerability-scanner](vulnerability-scanner/README.md) | exposure management (Greenbone) |

## Models and agents

| Module | What it does |
|---|---|
| [gateway](gateway/README.md) | the project's own LLM gateway (inference slot) |
| <a href="https://github.com/ggml-org/llama.cpp"><picture><source media="(prefers-color-scheme: dark)" srcset="llamacpp/logo/icon-dark.svg"><img src="llamacpp/logo/icon-light.svg" alt="llama.cpp logo" height="20"></picture></a> [llamacpp](llamacpp/README.md) | inference with llama.cpp's server |
| <a href="https://github.com/Niko1221/Strata"><img src="strata/logo/icon.svg" alt="Strata logo" height="20"></a> [strata](strata/README.md) | inference for one mixture-of-experts model |
| <a href="https://openwebui.com"><img src="openwebui/logo/icon.png" alt="Open WebUI logo" height="20"></a> [openwebui](openwebui/README.md) | chat interface |
| [orchestration](orchestration/README.md) | the orchestration controller |
| [orchestration-mcp](orchestration-mcp/README.md) | read-only MCP server over the controller's queue |
| <a href="https://github.com/NousResearch/hermes-agent"><img src="agent-runtime-hermes/logo/icon.svg" alt="Hermes Agent logo" height="20"></a> [agent-runtime-hermes](agent-runtime-hermes/README.md) | agent runtime provider (Hermes Agent, pinned) |
| [parley](parley/README.md) | push-to-talk voice page |
| <a href="https://github.com/idiap/coqui-ai-TTS"><img src="tts/logo/icon.png" alt="Coqui TTS logo" height="20"></a> [tts](tts/README.md) | text-to-speech service |

## Platform, edge and operations

| Module | What it does |
|---|---|
| <a href="https://caddyserver.com"><img src="caddy/logo/logo.svg" alt="Caddy logo" height="20"></a> [caddy](caddy/README.md) | the edge: reverse proxy for one deployment |
| <a href="https://www.keycloak.org"><img src="keycloak/logo/icon.svg" alt="Keycloak logo" height="20"></a> [keycloak](keycloak/README.md) | identity provider |
| [technitium](technitium/README.md) | DNS server |
| [tunnel](tunnel/README.md) | remote tunnel connector |
| <a href="https://prometheus.io"><img src="prometheus/logo/icon.svg" alt="Prometheus logo" height="20"></a> [prometheus](prometheus/README.md) | metrics, alert rules and routes |
| [ntfy](ntfy/README.md) | notifications |
| [lab-checks](lab-checks/README.md) | runs the invariants register hourly and pages on red |
| [ci-runner](ci-runner/README.md) | CI job slots, each job in a fresh VM |
| <a href="https://about.gitea.com"><img src="gitea/logo/icon.svg" alt="Gitea logo" height="20"></a> [gitea](gitea/README.md) | git forge with container registry |
| <a href="https://www.openproject.org"><img src="openproject/logo/logo.png" alt="OpenProject logo" height="20"></a> [openproject](openproject/README.md) | project management |
| [publishing](publishing/README.md) | gate and publish module output to static hosting |

## Home services

| Module | What it does |
|---|---|
| <a href="https://docs.paperless-ngx.com"><img src="documents/logo/icon.svg" alt="Paperless-ngx logo" height="20"></a> [documents](documents/README.md) | document management (Paperless-ngx) |
| <a href="https://jellyfin.org"><img src="media/logo/icon.svg" alt="Jellyfin logo" height="20"></a> [media](media/README.md) | media server |
| <a href="https://github.com/seerr-team/seerr"><img src="media-automation/logo/icon.png" alt="Seerr logo" height="20"></a> [media-automation](media-automation/README.md) | media library automation |

Product names and logos belong to their owners and are used only to identify each product; see [TRADEMARKS.md](../TRADEMARKS.md).
