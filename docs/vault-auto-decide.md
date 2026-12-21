---
summary: "The auto-decide evaluator: one proposal and its verdict judged by a policy, the hard never-automatic list, the verdict binding, the notes and the backtest."
summary_of: outline:sha256:70dff61608fab723
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Auto-deciding validated vault proposals: the evaluator

`hnx vault auto-decide` is rung 2 of the auto-decide ladder: the rules, on paper. It judges a vault
proposal and the proposal-validator's verdict on it with a written policy, and says what a policy
would do. **Nothing here approves or denies anything**: the evaluator reads two notes and a policy
and returns a decision; the broker's policy approver and the StackStorm rule that would act on it
are later rungs. See [the vault server](mcp-vault.md) for the notes themselves and
[the broker](broker.md) for who may approve.

## One proposal

```
hnx vault auto-decide eval PROPOSAL VERDICT --policy FILE [--vault DIR] [--card-label L]
                           [--now T] [--waive-stamps] [--clef JSON] [--waive-floor]
```

It prints one JSON decision: `decision` (`approve`, `deny` or `person`), the `rule` that matched,
the `note` it would write, `code` and `reasons`, `enforceable`, the `hard_never` term if one held it
and `underlying` (what the rules alone would have said). `person` always means "a human decides" and
carries its reason in `code`. `--vault` lists the vault so a DUPLICATE can be checked against real
files; without it a DUPLICATE is left to a person.

## What decides, in this order

1. **The hard never-automatic list**, in code (`homelabnext/autodecide/hardnever.py`), on content: the
   file name, the title, the whole text and the verdict's text. It covers MFA and factors, sign-in and
   identity (Authentik, SSO, passwords), host access (sudo, SSH keys), network lock-out (firewall,
   router, UniFi, VPN), and the gate itself (approvers, the broker manifest, the policy file,
   charters, CODEOWNERS). It holds approvals and denials, in every mode. Matching is by whole word or
   phrase after Unicode folding, so `ＭＦＡ` and `m<zero-width>fa` are caught. A policy may add terms
   (`hard_never.add`) and can never remove one: a file that tries is refused. A note that cannot be
   read in full counts as a hit. A rule that only *watches* sudo, SSH or MFA activity is held too: that
   is the price of failing closed, and narrowing it is a decision to make on the shadow's numbers.
2. **The mode**: `off` leaves everything to a person.
3. **The shape of the two notes**: front matter that agrees with itself, the fields present, no
   never-auto agent, no `escalate` flag on the verdict, no cut or screened text.
4. **The verdict's binding**: its `proposal_sha256` must equal the sha256 of the proposal text. A
   different sha, or no stamp (an old verdict), is left to a person. `--waive-stamps` and the backtest
   treat a missing stamp as "unstamped" and report it separately; a present stamp must still match.
5. **The rules**, first match wins; no match is a person. An approve rule can only name
   `VALIDATED` and `VALIDATED-WITH-CAVEATS`; a rule that matches but misses a requirement
   (`duplicate_of`, `superseded_by`) leaves the proposal to a person and never falls through.
6. **Never approved**: certain types (completion, capability and escalation requests) and text that
   names the guard rails themselves.
7. **The note**, built from fields by a template, never by a model. A DUPLICATE names the files it
   duplicates, which must exist in the vault listing, and what is new; at most 2,000 characters (a
   longer note is shortened, keeping the first two paths).

8. **The severity floor** (question set v4, operator rule 2026-12-21), in code
   (`homelabnext/autodecide/floor.py`), so no policy file can weaken it. Three questions are answered
   three times, by the filer (the proposal's front matter), the validator (its verdict's front matter)
   and Clef-2 (`--clef`): `modifies_access` (grants, ACLs, firewall, accounts, keys, tokens,
   permissions), `deletes_existing` (existing files or data; the proposal's own temporary files
   excluded) and `affects_other_systems` (an outage, a lost capability, a broken consumer, removed
   monitoring). A `yes` or `unsure` from any source on any question sets the severity floor to HIGH,
   and HIGH is never decided automatically: an approval or a denial becomes `person` with code
   `floor-high`. A missing field, an unreadable value or a source that did not answer counts as
   `unsure`, so **an old verdict without the fields is HIGH** and goes to a person. Only nine `no`
   answers (3 questions x 3 sources) leave the decision to the rules; the JSON carries `severity_floor`
   and `floor_detail` (the answers, the missing ones, where the sources disagree). The floor reads every front matter block of a note, so a later block cannot hide a `yes`, and a
   probability outside 0 to 1 counts as `unsure`. The backtest passes `floor="waive"` (old verdicts carry
   no answers) and `eval --waive-floor` does the same for a replay; a waived result is never
   `enforceable`. A live caller never waives. Until the filer, the validator and the Clef-2 caller all
   emit the three fields, every proposal floors HIGH.

`enforceable` is true only when the mode is `enforce`, the rule is not `shadow_only` and its group is
switched on in the policy's `enforce` block. A `shadow_only` rule (medium and high severity) can never
act, whatever the policy says. There are no caps or rate limits (operator ruling, 2026-12-20): a policy
that sets one is refused.

## The policy file

`schemas/broker/auto_decide.schema.json` (a draft) describes it; a synthetic worked example is
`examples/vault-auto-decide/auto-decide.yml`. The lab's real policy lives in the private overlay under
`lab/broker/` and only the operator changes it.

## Backtest

```
hnx vault auto-decide backtest --vault DIR --policy FILE [--json]
```

Over `proposed/`, `human/approved`, `human/completed`, `human/denied` and
`agents/findings/adjudication/` it evaluates every verdict whose proposal has a known operator
outcome (approved or completed is *approve*, denied is *deny*; still in `proposed/` is counted, not
scored) and compares. The dashboard's trailing banner comments are removed first. For each stamp
group (`missing`, `match`, `mismatch`), per class (detection, low, medium, high, other) and per
rule, it prints:

| Column | Meaning |
|---|---|
| n | verdicts scored |
| decided / coverage | the evaluator said approve or deny, not `person` |
| agree / agreement | of those, the share equal to the operator's decision |
| false-appr | the evaluator approved, the operator denied (the number that matters most) |
| false-deny | the evaluator denied, the operator approved |
| hard-never (would-appr) | held by the hard list, and how many of those the rules alone would have approved |

It also lists why verdicts were left to a person and the hard-list terms that held the most. The
backtest only reads: it never writes, moves or deletes anything in the vault. Old verdicts have no
stamp, so the backtest says what it learns about the rules, not about the binding of a verdict to its
proposal text.
