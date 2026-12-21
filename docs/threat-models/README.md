---
summary: 'Threat models, one per component: a 15-minute template (assets, entry points, STRIDE, controls, gaps) and the first two, the command broker and the LLM gateway.'
summary_of: outline:sha256:c3e25ec6f21b798a
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Threat models

A short, honest threat model per component. [The template](_template.md) takes about 15 minutes
to fill: component, assets, trust boundaries and entry points, STRIDE threats (one line each),
the controls that exist (each a link to a real file), the gaps, and the review date.

A new or changed component gets a threat model, and a security-sensitive pull request runs
`/security-review`. A model is a record of what was understood on its date, never a gate on a date.

| Component | Model | Headline gap |
|---|---|---|
| Command broker (`homelabnext/broker/`) | [broker.md](broker.md) | the risk gate is off unless configured |
| LLM gateway (`orchestrator/cmd/gateway`) | [gateway.md](gateway.md) | one process, in-memory limits; provider keys held as values |
