---
summary: 'Setting the lab up with an AI coding agent: what the agent adapts to your hardware and network, what you still decide, and why every example here is synthetic.'
summary_of: outline:sha256:157684082e4d8306
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Setting up with an AI coding agent

The recommended way to set a lab up from this repository is with an AI coding agent (any agent that
can read a repository, run commands and edit files) working in a clone of it, with you reviewing.
The repository is written to be read by one: contracts are JSON Schemas, every generator and gate is
a command, and every example is checked by a test, so the agent can change a file and learn
straight away whether the change holds.

## Examples are synthetic: adapt them

Everything shipped here describes an invented lab: addresses from the reserved documentation ranges
(see CONTRIBUTING.md), names under `example.internal`, role names such as `hv-01`.
None of it matches your hardware or network and none of it will work against them unchanged. The
examples are the shape to copy, not values to use. Keep your real values out of this public tree: they
belong in a private overlay ([private-overlay.md](private-overlay.md)), and `make leak-scan` refuses
real-looking addresses in the public one.

## What the agent does

- Reads [architecture.md](architecture.md), [build-order.md](build-order.md) and the closest example
  ([four-box-lab.md](four-box-lab.md), `examples/minimal/`), then asks you what your lab actually has.
- Turns your answers into your own site, guest and registry files (`hnx site validate`,
  `hnx guests validate`, `hnx registry validate`) in the private overlay, adapting names, addresses,
  VLANs, storage and GPUs to what you have.
- Renders resolver config, Terraform, cloud-init, inventory and network configs with `hnx gen`, and
  fixes what the validators reject.
- Runs the gates (`make precheck`, `make check`) after every change and reports what failed instead
  of working around it.
- Writes the swap record when you replace a product behind a capability (`hnx swap plan`).

## What you still decide

- What hardware and network the lab really is, and which capabilities you want first.
- Which product sits behind each capability, and when a swap goes ahead.
- Everything that touches a real machine: applying Terraform or Ansible, changing the router or
  firewall, enrolling hosts. Nothing here has been tested on real hardware, so read each plan before
  it runs and keep a way back.
- Secrets: they go in the secret store, never in a prompt, a commit or the public tree.
- Approvals. A person approves what the broker marks as needing approval; the agent prepares, you decide.

## A short start

1. Clone the repository, install it ([README](../README.md#quick-start)) and run `make precheck`
   so the agent starts from a clean baseline.
2. Tell the agent to read this page, `docs/architecture.md` and the example nearest to your lab,
   and to ask before assuming anything about your machines.
3. Have it create your private overlay from `examples/private-overlay/` and put your real values
   there, never in this tree.
4. Work one capability at a time, in the adoption order the [README](../README.md#how-it-is-meant-to-be-adopted)
   gives, reviewing each diff before you accept it.

<!-- docs lane proof, not for merge -->
