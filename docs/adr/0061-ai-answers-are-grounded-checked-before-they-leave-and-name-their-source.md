---
summary: An answer's indicators must be in its evidence or a person decides; a prompt is checked before it leaves the lab; every answer names its source.
summary_of: outline:sha256:1d8009783fb4c912
build: partly
---
# ADR-0061: AI answers are grounded, checked before they leave, and name their source

- **Status:** accepted (by the operator, 2026-12-22)
- **Date:** 2026-12-18
- **Related:** ADR-0007, ADR-0017, ADR-0030, ADR-0054, ADR-0059, [decide](../decide.md),
  [LLM gateway](../llm-gateway.md), [egress](../modules/egress.md); built:
  `homelabnext.grounding`, `homelabnext.prompt_egress` with the guard (`hnx prompt-check exec`),
  the `ai_answer` schema, the shared vectors and the gateway's half of the check
  (`orchestrator/internal/promptegress`, decision 6) and a person's release of one refused prompt
  at both doors (decision 9, `hnx prompt-check release`), and notice of a refusal (an alert at the
  gateway, `hnx prompt-check refused` at the guard); not built: the broker taking a grounding
  outcome into its risk score (decision 3; the Approvals page only shows it), and a cascade's
  `ai_answer` record naming the pinned model and the gateway request id (decision 8)
- **Depends-on:** ADR-0033, ADR-0038, ADR-0055

## Context

A model can cite an address, a hash or a technique that was never in what it was shown, and
the answer reads the same as a true one. A prompt can carry a credential or a block of raw
logs to a provider outside the lab; the label check (ADR-0033) judges the label, not the text.
And when a model is swapped, nothing on an old answer says which model, or which plain code,
produced it. The lab already has the parts: a cascade that ends at a person, a screener that
finds secret shapes, a gateway that knows which roles leave the lab. They are not joined. Some
callers reach a hosted model through a provider's own command-line client and never pass the
gateway. The three ideas are adopted from the AiSOC project (MIT at its tag v23.9.0); the code
is this project's.

## Decision

1. **Grounding is plain code.** `homelabnext.grounding.check(answer, evidence)` extracts the
   concrete indicators an answer cites (addresses, hashes, URLs, host names, accounts, CVE and
   ATT&CK ids) and looks each one up in the evidence the model was given. No model is asked.
2. **Four outcomes: `grounded`, `review`, `no-claims`, `error`.** `review` is any cited
   indicator absent from the evidence, or a score under the caller's floor. An answer that
   cites nothing is `no-claims`, never `grounded`. A fault in the check, or no evidence, is
   `error`. A technique id absent from the pinned ATT&CK table is never grounded.
3. **Nothing acts automatically on `review` or `error`.** In the cascade a grounded tier
   abstains, so the item escalates and ends at `human` with `acted` false; no cascade rule
   changes. At the broker the outcome is an input to the risk gate (ADR-0054) and maps to
   waiting for a person. There is one path to a person, not two.
4. **A prompt bound for a model outside the lab is checked first, and refused, not cleaned.**
   `homelabnext.prompt_egress.check(prompt)` refuses a private key, a token, a keyed secret, a
   deny-list term, a private address, a raw log dump, and text it cannot scan. A refused call
   is not made. The check applies only where a call leaves the lab; a local role is not checked.
5. **The prompt check fails closed.** An error in the check, unreadable settings or an
   unexpected call shape is a refusal.
6. **Two doors, one rule.** A caller that uses a provider's command-line client runs it through
   the guard (`hnx prompt-check exec`), which reads the prompt, applies the rule and only then
   starts the client; a module that declares such a client without the guard fails readiness.
   The gateway applies the same rule to a role that leaves the lab, after label admission and
   before any upstream attempt; a refusal is a 403 that consumes no limit and is never answered
   by another role. Both implementations pass one set of vectors
   (`conformance/fixtures/prompt_egress_vectors.json`). Until the gateway applies the rule, no
   deployment that leaves the lab is added to it.
7. **Every decision of either check is one text-free record**: digest, size, verdict, classes
   and counts, rule version. Never the prompt, the answer or a matched value.
8. **Every answer names its source.** The `ai_answer` record gives `source` (`code`, `model`
   or `human`), the producer, the model role and pinned model, the gateway request id, and
   `why`: each cheaper path tried and the reason it was not enough. The cascade derives it
   from its trace. A model call that passes neither the gateway nor the guard is a defect.
9. **A person can overrule each ruling.** An operator releases one refused prompt by its
   digest, for one use; a person accepts a `review` answer in the queue it reached. Both are
   recorded as theirs. Agents cannot release. Nothing here expires on a date.

## Consequences

- An invented indicator stops an automatic step and is shown to a person by kind.
- A hosted call can fail where it worked before; the job sees a refused call and the operator
  sees a held prompt. Public text that quotes an example credential or log lines will be
  refused until released or allowed.
- Grounding proves presence, not truth: a real technique that is the wrong choice passes.
- Old answers can be traced to a model and a reason when models change.
- The screener's patterns now also gate egress, so a change to them needs both uses tested.
- The rule exists in two languages once the gateway applies it; the vectors keep them equal.

## Alternatives

- Ask a second model to judge the answer: rejected, it adds a model to the thing being checked
  and costs a call per answer.
- Clean the prompt and send it (pseudonymise, restore after): rejected, a cleaner that misses
  one value has already sent it; a refusal has not.
- Check prompts only at the gateway: rejected, the hosted calls that exist do not pass it.
- A new router in front of every model call: rejected, the cascade already orders plain code
  before models and records why; a second chooser would disagree with it.
- Treat an answer with no indicators as fully grounded: rejected, it would pass an answer that
  says nothing checkable.
