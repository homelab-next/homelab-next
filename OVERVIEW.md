<!-- SPDX-License-Identifier: Apache-2.0 -->
# HomelabNext: what it is and why

A plain-language overview of the project: the problem it answers, the idea, how it works, what it
can do, how people stay in charge, and where it stands. It has no commands or code. The links are
collected under "Go deeper" at the end.

## In one minute

HomelabNext is for people whose homelab has grown into a pile of products glued together by hand.
It treats every job the lab does (querying data, sending a notification, opening a case, serving a
model) as a capability: a slot with an agreed shape. A product that fills a slot is a tenant, and any
tenant can be lifted out and replaced by a DNS flip and an adapter, not a rewrite. A conformance
suite, a test every candidate must pass, proves the replacement before it goes live, and new
automation runs in shadow before it is allowed to act. Its scope is a whole cyber threat
intelligence (CTI) company in one lab: collecting, analysing, detecting, responding, publishing and
running the platform underneath. AI agents do most of the work, but only through a broker that
checks, limits and records every action, and people decide the risky ones. It is pre-alpha: the
contracts and tests are real, and parts that need a real server are still being proven.

## The problem

**Takeaway: a lab that grows by adding products ends up locked into them.**

Every product added to a lab gets wired to its neighbours by address, by name, by quirk. After a
year, replacing the SIEM, the case system or the model server means touching everything that
talked to it. So the lab stops changing: a better product appears and you cannot afford to adopt it.
HomelabNext exists to keep a lab changeable as it grows.

## The idea

**Takeaway: keep the shape of each slot, and let the products come and go.**

Picture the lab as a grid of cells. Each cell is a capability, such as "run queries on the lake" or
"send a notification". The project's own mark is exactly this: a three-by-three grid with one cell
lifted out of its slot, ready to be swapped.

- A **contract** is the shape of the slot: a written schema, protocol or event type. You own the
  contract. Products are tenants of it.
- A **capability** is one cell, reachable by a logical name, never by a product's address. A registry
  records which product currently fills each cell.
- An **adapter** is the small piece that makes a new product fit an existing slot. Product-specific
  code lives in one place per product, so changing your mind costs one adapter.
- A **conformance suite** is the check before anything goes in: a runnable test that any
  implementation of a capability must pass. The incumbent passes it, and so must the candidate.

That is the promise: any one component can be replaced with a DNS flip and an adapter, not a
rewrite. Replaceability is measured, not asserted. The suites run against in-memory fakes in CI and
against real containers in a laptop-sized reference environment.

## How it works

**Takeaway: a handful of simple mechanisms make every swap cheap and every choice recorded.**

- **Names, not addresses.** Every capability has a logical name, and a CI gate rejects raw
  endpoints. Models work the same way: consumers ask for a role such as "fast classifier", and only
  the LLM gateway maps the role to an actual model.
- **Contracts are files in git.** They evolve by adding, never by breaking, and frozen baselines are
  checked in CI. Where an open standard is implemented well (S3, Iceberg, SQL, OCSF), the contract
  simply is that standard.
- **One primary per capability.** Each cell has one product doing the job. Candidates under
  evaluation or on their way out are marked and have nothing bound to them.
- **Modules.** A module is the packaged form of a product or feature: a provider module fills one
  slot, a feature module adds behaviour on top. A module declares what state it keeps and never
  touches another module's storage.
- **A swap is a nine-step procedure.** The incumbent passes the suite; the candidate passes on
  staging; both run side by side; parity must hold for a declared window; only then does the
  registry flip. The old component stays stopped, not destroyed, for a rollback window, then is
  decommissioned and the swap recorded.
- **Public code, private lab.** This repository is public and holds only invented example data. A
  real lab keeps its inventory, module choices and records in a separate private repository, the
  **overlay**, which the same tools read. Secrets live in neither: git holds their names, a secrets
  store holds the values.
- **Detections as code.** Detection rules ship with test fixtures and are cited by a logical id, so
  the SIEM can change without losing them.
- **Data carries its sensitivity.** Every record has a TLP label, derived data inherits the strictest
  label of its inputs, and every view, export and model has a ceiling it may not read above.
- **Knowledge as registers.** Lessons (what went wrong and why), runbooks (the right order for a
  job) and invariants (properties that must stay true, checked on a schedule) are records, not wiki
  pages. A red invariant is a fact to explain, never a note to ignore.
- **Recoverable by design.** Every stateful product has an export path exercised by a restore drill.
  The project also says where modularity is the wrong goal: the hypervisor is not swappable, there is
  no message bus under the data plane, and there is no internal framework.

## What it can do

**Takeaway: the scope is the whole of a CTI company, grouped into a few families of capability.**

The core contracts cover eighteen capabilities, each with a conformance suite. The modules that fill
them fall into these groups.

- **Data and query.** Store raw and structured data in an object store, catalogue it as lake tables,
  query it with SQL, write OCSF-shaped batches, hold relationships in a graph, and search the lab's
  own documents. This is the long-term memory for intelligence.
- **Detection and response.** Collect and route logs, watch the network, raise and deduplicate
  alerts, notice when a log source goes silent, ingest honeypot events, investigate endpoints, run
  cases, and automate the response.
- **Threat intelligence and analysis.** Run a threat-intelligence platform, enrich observables,
  ingest indicators daily, analyse files statically and in a sandbox, follow feeds, and research a
  topic with a local assistant.
- **Vulnerability and exposure management.** Scan for exposure, and audit cloud posture weekly,
  read-only.
- **Self-assessment.** Emulate adversaries and validate attack techniques against your own lab,
  never anyone else's.
- **Models and agents.** Serve models locally behind one gateway, chat with them, schedule agent
  sessions, give agents a runtime, and talk to the lab by voice.
- **Publishing.** Send finished output off the lab through one gated path, where every item carries
  a claimed TLP label and one module is the only identity allowed to publish.
- **Platform and operations.** Front everything with an edge proxy and single sign-on, run DNS, a
  tunnel, metrics and alerting, notifications, scheduled invariant checks, a CI runner, a git forge
  and project management. Backups have their own conformance suite and restores are drilled.
- **Home services.** Documents and media for the household side of the same lab.

## How people stay in charge

**Takeaway: agents do the work, but they act only through a broker, and people decide anything risky.**

The repository is written for AI agents to read and operate: contracts are machine-readable, every
generator and check is a command, and every example is tested, so an agent learns at once whether a
change holds. Setting up your own lab is meant to be done with an AI coding agent while you review.

- **The broker is the only door.** An agent gets no shell and no writable directory. It asks for a
  named action. The broker checks it against a default-deny list, runs a pinned handler and writes an
  audit record for every outcome, allowed or refused.
- **Actions have tiers.** Reads and limited writes can be granted. Execute and privileged actions
  always need approval, and an approval is bound to the exact request, so a changed request no longer
  matches.
- **Risk is scored.** One tunable policy decides whether an action runs, runs and tells someone,
  waits for a person, or is reserved for the operator.
- **Each agent is its own principal.** It holds its own short-lived credential, and each run is traced
  and budgeted. Agents are not the operator.
- **Shadow before live.** New automation first runs in shadow: it makes every check short of the real
  action, so its behaviour can be recorded and compared before it is allowed to act.
- **Agents prepare, people decide.** Proposals, approvals and verdicts are records on a read-only
  status hub, and a person can always overrule an agent's finding.

Agents run on a runtime provider, scheduled by an orchestration controller, and talk to models through
the project's own gateway. The gateway enforces a locality rule: a role marked local-only, and
everything in its fallback chain, stays on local models. Agents also defend the lab: they audit its
exposure and coverage and propose detections and fixes through the same gate.

## Where it stands

**Takeaway: the contracts and tests are real; proof on real hardware is still in progress.**

- It is pre-alpha. Expect breaking changes. A checklist says what is proven and what still needs a
  real server.
- It is not a turnkey product or a framework. You assemble a lab from modules, with an AI agent and
  your own review.
- Some parts are marked experimental or frozen, such as Code Mode and the StackStorm playbook engine.
  Their code and tests stay, but they do not block a merge.
- Many decision records are still proposed rather than accepted, and some accepted ones are only
  partly built. Each record's status line says which.
- The examples are synthetic. Your addresses, credentials and choices belong in your own overlay.

## Go deeper

- [README.md](README.md): quick start and the map of the repository.
- [docs/getting-started.md](docs/getting-started.md) and
  [docs/ai-assisted-setup.md](docs/ai-assisted-setup.md): installing, and setting up a lab with an agent.
- [docs/architecture.md](docs/architecture.md): the layers, the spine and the swap procedure.
- [docs/adr/](docs/adr/README.md): every design decision with its reasons, for example
  [names not addresses](docs/adr/0002-registry-and-dns-aliases.md),
  [swap procedure](docs/adr/0005-swap-procedure-and-conformance.md),
  [agents act only through the broker](docs/adr/0030-agents-act-only-through-the-broker.md),
  [TLP ceilings](docs/adr/0033-data-carries-tlp-every-reader-has-a-ceiling.md) and
  [risk scoring](docs/adr/0054-the-broker-scores-each-actions-risk-and-holds-risky-ones.md).
- [docs/capabilities/](docs/capabilities/README.md), [modules/README.md](modules/README.md) and
  [docs/conformance.md](docs/conformance.md): what each capability promises, which modules fill it, and how it is tested.
- [docs/swap.md](docs/swap.md), [docs/broker.md](docs/broker.md),
  [docs/llm-gateway.md](docs/llm-gateway.md), [docs/registers.md](docs/registers.md) and
  [docs/private-overlay.md](docs/private-overlay.md): the swap kit, the broker, the gateway, the registers and the public/private split.
- [docs/checklist.md](docs/checklist.md): what is proven and what is not.
