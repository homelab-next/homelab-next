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
| [garage](garage/README.md) | object store (S3 API), single node |
| [iceberg-rest](iceberg-rest/README.md) | lake catalog: Apache Iceberg REST server |
| [lakekeeper](lakekeeper/README.md) | lake catalog: Lakekeeper over PostgreSQL |
| [trino](trino/README.md) | lake query engine, single node |
| [lake-writer](lake-writer/README.md) | commits staged OCSF batches to the lake tables |
| [lake-mcp](lake-mcp/README.md) | read-only MCP server over the lake query slot |
| [synapse-cortex](synapse-cortex/README.md) | graph store |
| [nifi](nifi/README.md) | dataflow engine |
| [agent-facts](agent-facts/README.md) | read-only facts about the agent fleet for the agents that manage it (off by default) |
| [context](context/README.md) | hybrid search index over the site's git sources, for agents |
| [memory-files](memory-files/README.md) | read-only counts of memory kept as markdown files, and which entries stand in several files (off until a site selects it) |
| [core-recovery](core-recovery/README.md) | the recovery criteria (restores proven, targets met, exports exercised, dumps current) and the role that runs them on the backup host |
| [records-checks](records-checks/README.md) | checks of the broker's records tree: decisions by a person, a finding per run, room left (off until a site selects it) |
| [ups](ups/README.md) | ordered shutdown on UPS power: each host runs its own part of the plan, a dry run unless the site says to act |

## Detection, SIEM and sensors

| Module | What it does |
|---|---|
| [wazuh](wazuh/README.md) | SIEM source and hot index (manager, indexer, dashboard) |
| [vector](vector/README.md) | log pipeline aggregator and enrichment sidecar |
| [suricata](suricata/README.md) | network sensor (IDS) on a capture host |
| [zeek](zeek/README.md) | network sensor (traffic logs), one container per capture interface |
| [alert-intake](alert-intake/README.md) | turns SIEM alerts into deduplicated alert records |
| [codemode](codemode/README.md) | the Code Mode sandbox host: runner service, broker links, firewall by user (off until granted) |
| [audit-trail](audit-trail/README.md) | AI-agent audit events with ATT&CK tags into the lake |
| [github-audit](github-audit/README.md) | the organization's GitHub audit log into the lake (ships switched off) |
| [vulnerability-intake](vulnerability-intake/README.md) | host vulnerability scans (Trivy) into the lake's vulnerability_finding table |
| [source-census](source-census/README.md) | flags log sources that went silent |
| [agent-ops](agent-ops/README.md) | each agent run's trace in one lake table, red when a finished run's trace has a gap or a run spent more than its budget; off until a site selects it |
| [agent-watch](agent-watch/README.md) | tells once a day which agent asked the broker for something outside its grant; off until a site selects it |
| [identity-roster](identity-roster/README.md) | daily counts of local accounts and standing sudo grants across listed hosts; off until a site sets the hosts and key |
| [risk-score](risk-score/README.md) | scores each visible host from its findings; a host it cannot see has no score |
| [daily-brief](daily-brief/README.md) | writes one dated brief a day from the lake, for the status hub to show |
| [retro-hunt](retro-hunt/README.md) | searches the lake's history once a day for newly known indicators; a hit is found later, never an alert |
| [honeypot](honeypot/README.md) | ingests honeypot events and writes a daily intel report |
| [velociraptor](velociraptor/README.md) | endpoint forensics |
| [dfir-iris](dfir-iris/README.md) | case management |
| [stackstorm](stackstorm/README.md) | automation and response engine |

## Threat intelligence and analysis

| Module | What it does |
|---|---|
| [misp](misp/README.md) | threat-intelligence platform |
| [intelowl](intelowl/README.md) | observable enrichment |
| [cti-research](cti-research/README.md) | Moriarty: scheduled CTI briefs through the research service, run as orchestration job units |
| [intel-ingest](intel-ingest/README.md) | daily job writing threat-intel indicators as graph nodes |
| [cti-pipeline](cti-pipeline/README.md) | site-built threat-intelligence app run as orchestrated jobs |
| [assemblyline](assemblyline/README.md) | file analysis pipeline for self-audit |
| [cape](cape/README.md) | dynamic-analysis sandbox for that pipeline |
| [ghidra](ghidra/README.md) | static-analysis stage for that pipeline |
| [research-intake](research-intake/README.md) | takes a suspicious file with its origin on a closed research machine; no way out |
| [freshrss](freshrss/README.md) | feed reader |
| [research](research/README.md) | local deep-research assistant |
| [searxng](searxng/README.md) | metasearch service |

## Self-assessment and validation (lab-internal)

| Module | What it does |
|---|---|
| [caldera](caldera/README.md) | adversary-emulation server |
| [stratus](stratus/README.md) | cloud attack-technique validation |
| [raptor](raptor/README.md) | self-assessment framework |
| [prowler](prowler/README.md) | weekly read-only cloud-posture audit |
| [atomic-red-team](atomic-red-team/README.md) | scheduled self-audit with a reviewed set of scenario tests |
| [artex-cc](artex-cc/README.md) | assessment-engine MCP surface: scope_show and scope_classify (first ship) |
| [range-composer](range-composer/README.md) | named emulation ranges from golden templates: dry plans only |
| [vulnerability-scanner](vulnerability-scanner/README.md) | exposure management (Greenbone) |

## Models and agents

| Module | What it does |
|---|---|
| [gateway](gateway/README.md) | the project's own LLM gateway (inference slot) |
| [llamacpp](llamacpp/README.md) | inference with llama.cpp's server |
| [strata](strata/README.md) | inference for one mixture-of-experts model |
| [openwebui](openwebui/README.md) | chat interface |
| [orchestration](orchestration/README.md) | the orchestration controller |
| [orchestration-mcp](orchestration-mcp/README.md) | read-only MCP server over the controller's queue |
| [agent-runtime-hermes](agent-runtime-hermes/README.md) | agent runtime provider (Hermes Agent, pinned) |
| [parley](parley/README.md) | push-to-talk voice page |
| [tts](tts/README.md) | text-to-speech service |

## Platform, edge and operations

| Module | What it does |
|---|---|
| [caddy](caddy/README.md) | the edge: reverse proxy for one deployment |
| [keycloak](keycloak/README.md) | identity provider |
| [technitium](technitium/README.md) | DNS server |
| [tunnel](tunnel/README.md) | remote tunnel connector |
| [prometheus](prometheus/README.md) | metrics, alert rules and routes |
| [ntfy](ntfy/README.md) | notifications |
| [lab-checks](lab-checks/README.md) | runs the invariants register hourly and pages on red |
| [ci-runner](ci-runner/README.md) | CI job slots, each job in a fresh VM |
| [gitea](gitea/README.md) | git forge with container registry |
| [openproject](openproject/README.md) | project management |
| [publishing](publishing/README.md) | gate and publish module output to static hosting |
| [update-relay](update-relay/README.md) | allowlisting proxy for update downloads |

## Home services

| Module | What it does |
|---|---|
| [documents](documents/README.md) | document management (Paperless-ngx) |
| [media](media/README.md) | media server |
| [media-automation](media-automation/README.md) | media library automation |
