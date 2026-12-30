---
summary: A written policy may approve one kind of waiting request, vault.gate, unchanged; it is never a person, a person's word wins and it has its own off switch.
summary_of: outline:sha256:245bc3f4f4d1c356
build: built
---
# ADR-0069: Let a written policy approve one kind of request

- **Status:** accepted (by the operator, 2026-12-30)
- **Date:** 2026-12-29
- **Related:** ADR-0017 (the broker service), ADR-0054 (the risk gate),
  [Broker service](../broker.md) ("A written policy as approver")

## Context

Some waiting requests are detection-rule proposals that pass every written check, and a person
presses approve on each without changing anything. The owner wants to be able to let those pass
later. An agent must not get that power: an agent reads untrusted text.

## Decision

1. The broker takes a third kind of approver, `policy`: a relay that reports what a written
   policy file decided about one waiting request. The broker does not judge the proposal itself.
2. It may approve `vault.gate`, unchanged, and nothing else. That list is a constant in the code;
   a manifest can only name it. Its entry also names which requests (`only`): header values the
   filing bridge wrote into the request's text. The header's sha256 is the approval's text digest.
3. It never denies, changes a text, decides a record, places or releases a hold, raises or
   resolves a recall, or stops or starts the fleet. Nothing that asks for a person accepts it.
4. Its approval names the policy's digest, the rule, and the digests of the text and verdict. The
   digest must be the manifest's, when it approves and when the request runs.
5. A person's word wins: after any person's approval or denial the policy is refused, and a
   person may still deny what a policy approved while it is pending.
6. It is off while the fleet is stopped, the emergency switch is set or `policy-approvals.off`
   exists; a switch that cannot be read is off.
7. Nobody gets the power by upgrading: the owner adds the manifest entry and the relay.

## Consequences

The owner gets fewer presses, and must keep the policy file and its digest in the manifest in
step. The broker trusts the relay's user for what the policy said, as it trusts the hub for who
signed in. A manifest with an approver of the issuer `policy` needs broker 1.16.

## Alternatives

- **Let agents approve** (`allow_agent_approvers`): it admits an agent for every action.
- **Approve outside the broker** (write the decision into the queue directly): no allowlist, no
  digest binding, no audit record and no switch in one place.
