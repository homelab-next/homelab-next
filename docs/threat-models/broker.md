---
summary: 'Threat model of the command broker: assets, entry points, STRIDE threats, the controls that exist (with files) and the gaps found on 2026-12-18.'
summary_of: outline:sha256:a618c64e4ddc6a13
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Threat model: the command broker

Filled from [the template](_template.md).

- **Component:** the broker service. Code `homelabnext/broker/` ([`server.py`](../../homelabnext/broker/server.py),
  [`service.py`](../../homelabnext/broker/service.py), [`approvals.py`](../../homelabnext/broker/approvals.py),
  [`execute.py`](../../homelabnext/broker/execute.py), [`gate.py`](../../homelabnext/broker/gate.py)); page
  [broker.md](../broker.md); decision [ADR-0017](../adr/0017-broker-service.md); risk gate
  [ADR-0054](../adr/0054-the-broker-scores-each-actions-risk-and-holds-risky-ones.md).
- **Reviewed:** 2026-12-18, an agent working from the code and the docs; the operator may overrule any line.

## Assets

- The authority to change the lab: every `execute` and `privileged` action (restart a service, block a
  domain, isolate a host).
- The audit trail (`<state>/audit/`): the evidence of who asked for what.
- Approvals: a person's decision, single use and bound to one request digest.
- Secrets handed to handlers (their environment files) and the HMAC key `digest.key` that hides
  secret arguments in digests.
- The operator's attention: approval pages to a phone are a finite channel.

## Trust boundaries and entry points

| Entry point | Who reaches it | How the caller is identified |
|---|---|---|
| Unix socket (`hnx broker serve`) | agents, approval relays, operators, Code Mode runners and sandboxes, each a peer the manifest lists | the kernel's peer uid (`SO_PEERCRED`) mapped through the manifest; the body never names the actor |
| `hnx broker` CLI with `--as` | a developer | asserted, accepted only when the manifest says `dev_identity: true` |
| Handler sockets (`/run/hnx-broker-handlers/`) | the broker only | the unit answers the broker's uid only and refuses a digest other than its document's |
| Manifest, policy and handler files | the operator and the deploy | file ownership; the handler digest is checked before every run |
| Outbox relay to the events bus | the relay peer | bus account and credentials; see [broker.md](../broker.md#publishing-events-the-outbox-relay) |
| Notifier (ntfy) | outbound only | token by secret reference |

## Threats (STRIDE, one line each)

| | Threat | Control |
|---|---|---|
| **S**poofing | An agent claims another agent's identity or an approver's. | Peer uid mapping and `actor-in-body` refusal ([`server.py`](../../homelabnext/broker/server.py), [`tests/broker/test_broker_server.py`](../../tests/broker/test_broker_server.py)); approver allowlist matched exactly on issuer and subject, no self-approval ([`approvals.py`](../../homelabnext/broker/approvals.py), [`tests/broker/test_broker_stage2b.py`](../../tests/broker/test_broker_stage2b.py)). |
| **S**poofing | A rootful process or helper poses as an operator. | An operator is only a peer the manifest lists; unlisted root is `unknown-caller` ([manifest schema](../../schemas/broker/manifest.schema.json)). |
| **T**ampering | A handler file is swapped before it runs. | The pinned `handler_digest` is checked before every run on a private copy; root-owned handler directories ([`execute.py`](../../homelabnext/broker/execute.py), [`tests/broker/test_broker_execute.py`](../../tests/broker/test_broker_execute.py)). |
| **T**ampering | A request is edited after it is approved, or an approval is replayed. | Approval binds the request digest, expires, and is consumed by an exclusive-create marker ([`approvals.py`](../../homelabnext/broker/approvals.py), [`tests/broker/test_broker_modified_approval.py`](../../tests/broker/test_broker_modified_approval.py)). |
| **R**epudiation | A call or refusal leaves no record. | One audit record per outcome, every record names the peer (`via`); no audit record, no action (`audit-unavailable`) ([`service.py`](../../homelabnext/broker/service.py), [`schemas/broker/audit.schema.json`](../../schemas/broker/audit.schema.json)). |
| **R**epudiation | The trail is edited or deleted after the fact. | Files are created exclusively and the state directory is owned by the broker user ([systemd unit template](../../ansible/roles/broker/templates/hnx-broker.service.j2)); no hash chain or off-host copy, see gaps. |
| **I**nformation disclosure | A secret argument or handler secret leaks through a digest, audit record or output. | Secret arguments are HMAC'd with `digest.key`; handler secrets are redacted from captured output and live in per-handler root-only env files ([`execute.py`](../../homelabnext/broker/execute.py), [`tests/broker/test_broker_execute.py`](../../tests/broker/test_broker_execute.py)). |
| **I**nformation disclosure | An approvals viewer reads request content. | `approvals-waiting` returns only ids, action, actor, target and states, never params or digest ([`server.py`](../../homelabnext/broker/server.py)). |
| **D**enial of service | An agent floods the socket, the approver's phone or the state disk. | Per-peer refusal limit, per-actor call rate, pending quota, page floor, 1 MiB and 10 s request bounds, connection cap with 4 slots kept for relays ([`server.py`](../../homelabnext/broker/server.py), [`requests.py`](../../homelabnext/broker/requests.py)); retention prune ([`state.py`](../../homelabnext/broker/state.py)). |
| **D**enial of service | A full state disk stops everything. | It fails closed (`audit-unavailable`), which is safe but total; sizing and a free-space alert are the operator's (see gaps). |
| **E**levation of privilege | A compromised broker runs arbitrary commands. | The broker has no privilege to change user: each exec action is a per-action socket unit that runs as the handler's own user with a hardened sandbox ([`hnx-broker.service.j2`](../../ansible/roles/broker/templates/hnx-broker.service.j2), [role README](../../ansible/roles/broker/README.md)); no fallback to running in-process. |
| **E**levation of privilege | A Code Mode program calls beyond its grant. | Broker-held capability tokens, enforced on every call, bound to actor, execution and code digest ([`codemode_tokens.py`](../../homelabnext/broker/codemode_tokens.py), [`tests/broker/test_broker_codemode_tokens.py`](../../tests/broker/test_broker_codemode_tokens.py)). |
| **E**levation of privilege | An agent performs a riskier action than it should without a human. | `execute` and `privileged` always need approval; the risk gate only raises ([`gate.py`](../../homelabnext/broker/gate.py), [`risk.py`](../../homelabnext/broker/risk.py), [`tests/broker/test_broker_gate.py`](../../tests/broker/test_broker_gate.py)). |

## Gaps

- **The risk gate is off unless configured** (medium): a deployment that never turns it on has only
  the manifest's `requires_approval` and tier rules; no check says which broker runs with the gate on.
  Next step: an invariant on the deployed broker's gate mode.
- **Shadow mode blocks nothing** (low): a policy left in `mode: shadow` looks protective in the
  decision records but is not.
- **The audit trail has no tamper evidence and no off-host copy** (medium): a broker-user compromise
  could rewrite or delete records, and retention deletes them after `audit_days` (default 400).
  Next step: ship records to the lake or a hash chain.
- **A full state disk stops every action, with no alert shipped** (medium): the docs say to alert on
  free space; nothing in this repository does.
- **Approval is one human, one channel** (medium): approval pages go to one phone via ntfy; a
  compromised hub (a relay peer) can approve as any allowlisted subject it claims. The hub's own
  threat model is not written.
- **Handlers are trusted code** (low): the digest pins the bytes, not their behaviour; a handler
  that is itself vulnerable to its params is covered only by its `params_schema` and its own tests.
- **Operator-only paths are a merge convention** (low): the manifest, policy and decision table are
  protected by CODEOWNERS review, not by the running broker.
