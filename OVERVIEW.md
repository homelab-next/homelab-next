<!-- SPDX-License-Identifier: Apache-2.0 -->
# HomelabNext: what it is and why

A plain-language overview of what this project lets you do, why that matters, and how it is
possible. It has no commands or code. The links are collected under "Go deeper" at the end.

## The big picture

With HomelabNext, one person can run the capabilities of a whole cyber threat intelligence (CTI)
company in a single lab, with AI agents doing the work and people making the decisions. The lab
collects intelligence, keeps it, detects threats, responds to them and publishes finished reports.
Until now that took a team and a stack of products wired together by hand, which nobody dared to
change.

Three promises make it practical. Any component can be replaced without a rewrite. Nothing goes
live until it has proven itself. And people stay in charge: agents prepare and act within limits, but
the risky decisions are yours. The rest of this page explains each outcome, then the few mechanisms
that make it possible.

## The problem

**Takeaway: a lab that grows by adding products ends up locked into them, and run by hand.**

A CTI company's work spans many specialist products. Wired together by hand, they trap the lab: each
product is tied to its neighbours, so a better product appears and you cannot afford to adopt it. And
every one of them needs a person watching it, so the lab is only as big as the people you have.

**So what:** without a different approach, capability is capped by team size and frozen by the past.

## Outcome 1: one person, a whole CTI company

**Takeaway: the project's scope is every job a CTI company does, run by one person with agents doing the work.**

A CTI company takes in raw signals, turns them into knowledge, defends against what it learns, and
tells others. HomelabNext covers that whole chain: intelligence collection, detection, response and
publishing, all in one lab. Agents handle most of the routine work along the chain, such as
enriching indicators and handling alerts. The person sets direction and decides the
risky steps. That split is what makes one operator enough.

The core contracts cover eighteen capabilities, each with its own test, and the groups under "What it
can do" below show the breadth.

**So what:** a capability that once needed a team becomes something one operator can run and
supervise.

## Outcome 2: replace any component without a rewrite

**Takeaway: you own the shape of each job, so products can come and go.**

Picture the lab as a grid of cells. Each cell is a **capability**: one job, such as "run queries on
the lake" or "send a notification". The project's own mark is this picture, a three-by-three grid
with one cell lifted out of its slot, ready to be swapped.

The usual trap is that every product gets wired to its neighbours until none can be replaced, so
the lab freezes while better products appear. Here the lab keeps the shape of the slot and treats
products as tenants. Callers ask for a capability by name, never by a product's address, and a
registry records which product fills each cell. When you change your mind about a product, you flip a
DNS name and write an **adapter**, the small piece that makes the new product fit the slot. Nothing
else in the lab notices.

**So what:** better products can be adopted when they appear, because changing one costs one
adapter, not a campaign.

## Outcome 3: nothing goes live without proof

**Takeaway: every replacement and every new automation earns its place before it can act.**

Before a replacement goes in, it must pass the **conformance suite** for its capability: a runnable
test that the current product already passes. Replaceability is measured, not claimed. The suites
run against stand-ins in CI and against real containers in a laptop-sized reference lab.

A swap then follows one fixed procedure. The new product runs beside the old one, their results must
match for a declared period, and only then does the registry flip. The old product is stopped, not
destroyed, for a rollback window. New automation follows the same spirit: it first runs in
**shadow**, doing every check short of the real action, so its behaviour can be compared before it is
allowed to run **live**. Restores of stateful products are drilled, not assumed.

**So what:** you find out a change is wrong while it is still harmless.

## Outcome 4: people stay in charge

**Takeaway: agents do the work, but only through a door that checks, limits and records everything.**

The repository is written for AI agents to read and operate, and setting up your own lab is meant to
be done with an AI coding agent while you review. Agents are powerful but fenced in.

- **One door.** An agent gets no shell and no free access. It asks the **broker** for a named action.
  The broker checks the request against a default-deny list and writes an audit record for every
  outcome, allowed or refused.
- **Tiers and approvals.** Reading and small writes can be granted. Anything that executes or
  changes privileged state needs a person's approval, and the approval is tied to the exact request,
  so a changed request no longer matches.
- **Risk is scored.** One tunable policy decides whether an action runs, runs and tells someone,
  waits for a person, or is reserved for the operator.
- **Every agent is its own identity.** It holds its own short-lived credential, and each run is
  traced and budgeted. Agents are not the operator.
- **Models stay home when they must.** Data is labelled with how sensitive it is, and a model role
  marked local-only never leaves local models.
- **People decide.** Proposals, approvals and verdicts appear on a read-only status hub, and a person
  can always overrule an agent's finding.

Agents also defend the lab itself: they audit its exposure and coverage and propose fixes through the
same door.

**So what:** you get the speed of agents without handing over the keys.

## What it can do

**Takeaway: eight families of capability, each achieving one thing.**

- **Remember everything.** A data lake holds raw and structured intelligence as long-term memory,
  and can be queried by people and agents alike.
- **Collect and understand.** Threat feeds, indicators and suspicious files are gathered, enriched
  and analysed, including in a sandbox.
- **Detect.** Logs and network traffic are watched, and alerts are raised, deduplicated and noticed
  when a source goes silent.
- **Respond.** Alerts become cases, investigations reach into endpoints, and responses can be
  automated.
- **Publish.** Finished intelligence leaves the lab through one gated exit, labelled with how widely
  it may be shared.
- **Know your own weak points.** Exposure scans, cloud-posture audits and adversary emulation test
  your own lab, never anyone else's.
- **Think and talk.** Local models, a chat interface and a voice interface give people and agents
  something to reason with.
- **Keep the machinery running.** Identity, DNS, metrics, notifications, backups, a forge and project
  management run the platform, and a home side holds documents and media.

**So what:** the whole chain from raw signal to published finding is covered, and each link can be
swapped on its own.

## How it works

**Takeaway: a few simple mechanisms make those outcomes possible.**

The outcomes above are possible because of the following.


**Takeaway: a few simple mechanisms underlie all of the above.**

- **Contracts.** A **contract** is the shape of a slot, a written schema or protocol kept in git and
  evolved only by adding. Where an open standard is well implemented, the contract simply is that
  standard.
- **One product per capability.** Each cell has one primary product, and candidates are marked and
  bound to nothing.
- **Modules.** A **module** packages a product or feature for a slot, declares the state it keeps and
  never touches another module's storage.
- **Public code, private lab.** This repository is public and holds only invented examples. Your
  real inventory, choices and records live in a separate private repository, the **overlay**, which
  the same tools read. Secrets live in neither: git holds their names only.
- **Knowledge as records.** Lessons, runbooks and checks for things that must stay true are records
  that agents and people both read, not wiki pages.
- **Honest limits.** The hypervisor is not swappable, there is no message bus under the data plane,
  and there is no internal framework.

**So what:** the outcomes are properties of the design, not promises of discipline.

## Where it stands

**Takeaway: the contracts and tests are real; proof on real hardware is still in progress.**

- It is pre-alpha, so expect breaking changes. A checklist says what is proven and what still needs a
  real server.
- It is not a turnkey product or a framework. You assemble a lab from modules, with an agent and your
  own review.
- Some parts are marked experimental or frozen. Their code and tests stay but they do not block
  progress.
- Many design decisions are still proposed rather than accepted, and some accepted ones are only
  partly built.
- The examples are synthetic, and your real values belong in your overlay.

**So what:** it is a foundation you can build on today, with the unfinished parts labelled.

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
  [docs/stackstorm.md](docs/stackstorm.md) (shadow mode), [docs/llm-gateway.md](docs/llm-gateway.md),
  [docs/registers.md](docs/registers.md) and [docs/private-overlay.md](docs/private-overlay.md): the
  swap kit, the broker, shadow runs, the gateway, the registers and the public/private split.
- [docs/checklist.md](docs/checklist.md): what is proven and what is not.
