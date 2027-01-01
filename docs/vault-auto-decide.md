---
summary: "The auto-decide evaluator: a policy judges one proposal and its verdict; the hard never list, the notes, the backtest, and a trial run that decides nothing."
summary_of: outline:sha256:9569cbbbedd738aa
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Auto-deciding validated vault proposals: the evaluator

`hnx vault auto-decide` is rung 2 of the auto-decide ladder: the rules, on paper. It judges a vault
proposal and the proposal-validator's verdict on it with a written policy, and says what a policy
would do. The evaluator only reads two notes and a policy and returns a decision. One command acts
on it, and only for detection rules: see [Acting](#acting). Nothing denies anything. See [the vault server](mcp-vault.md) for the notes themselves and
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

A policy may set `text_check: {detection_rule: effect}`. A proposal of the detection class (one
front matter block that says `type: detection-rule` and `agent: detection-engineering`, the agent
also in the file name) is then judged as the [trial](#the-trial-run) judges it *by meaning*: the
word list and `never_auto.text_names` hold nothing, the filer and the validator must both answer
`no` three times, and Clef-2 is not asked. Whatever they answer, only one kind of request is approved:
a **new** rule for the SIEM. Code sends these to a person:

| Code | What was found |
|---|---|
| `detection-effect` | a code block does more than raise an alert, changes a rule by a diff, retires another rule, or holds a network sensor's rule; or a child rule below level 5, or of one of your own rules (numbers of six digits), which could quiet its parent |
| `detection-change` | the title or the text asks to change, tune, switch off or delete a rule that exists |
| `detection-no-rule` | no code block holds a whole rule (a request to delete one has none) |
| `text-cut` | the text is over 20,000 characters |

The word check is coarse on purpose: a new rule whose text also says "retire rule 5710" waits for a
person. The form's `undo` field is the way back: "remove the rule" there means the proposed one. It reads English words, so it is no proof; what gets installed is judged again by its files.
Every other proposal is judged as above.
Text that talks to a reviewer, a builder or a tool instead of describing a rule is not looked for
by words, because that list never ends. What protects is elsewhere: the rule itself is judged by
code before it is installed.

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

## Acting

```
hnx vault auto-decide act --vault DIR --policy FILE --subject vault-auto-decide --ledger FILE
    --off FILE (--socket PATH | --relay-command WORD...) [--dry-run] [--metrics FILE]
```

One run (start it every few minutes) judges the waiting `vault.gate` requests, at most 50, and
approves those the policy lets through, as the broker's [policy
approver](broker.md#a-written-policy-as-approver). It never denies or changes anything; everything
else stays waiting for a person. `--relay-command` (an `ssh -T` to the broker host's forced stdio
relay) is the last option. It exits 2 without starting unless the mode is `enforce`,
`approve_detection` is the only group on, and its ledger, `--off` and metrics files are outside the
vault; 1 when the broker or the ledger fails.

It approves only when the request's header names a plain file in `proposed/`, that file has the
header's `sha256`, the header says nothing was redacted, the verdict in the lane is fresh, stamped
for that text and labelled as the header says, and the request still waits at a second look. The
ledger (mode 0600, no proposal text) holds each outcome. One text is approved at most twice (the
second when the first expired unused). A request a person decided first is not asked again.

It writes the `--off` file itself and stops when a file it approved stands in `human/denied/` with
the same text, when the broker twice answered that a person had decided, or when an approval could
not be written to the ledger. While that file exists, or cannot be looked at, a run does nothing.
**Only a person removes it.**

To switch it on:

1. Put `text_check`, `mode: enforce` and `approve_detection: true` (no other group) in the policy.
2. `act --policy FILE --print-digest` prints the `policy_digest` for the broker manifest; add the
   approver and its relay there, and give the relay user its login. Change the policy, change the
   digest.
3. Run with `--dry-run` and read what it would do.
4. Start the runs.

To switch it off, any one is enough: create the `--off` file, `hnx broker gate policy off`, set the
policy's mode to `shadow`, or take the approver out of the manifest.

## The trial run

The owner's trial (2026-12-23): replace the word list by a check of what a proposal *means*, and see
how that would have done before anything may act on it.

```
hnx vault auto-decide shadow --vault DIR --policy FILE --rows FILE
    [--classifier-url URL --classifier-model NAME [--classifier-key-file FILE] [--allow-plaintext]]
    [--probes DIR] [--max N]
hnx vault auto-decide report --vault DIR --rows FILE [--ledger FILE] [--since ISO] [--json]
```

**It decides nothing.** `shadow` reads the vault and appends to its rows file (mode 0600, under a
lock file, never inside the vault). It makes no broker call. A policy with `mode: off` judges
nothing; `mode: enforce` is refused. Each proposal in `proposed/` that has a labelled verdict is
judged twice: **today** (the rules above) and **meaning** (`text="record"`). What differs in
*meaning*, which is never enforceable:

* the hard never-automatic list and `never_auto.text_names` hold nothing back. The hits are still
  recorded, with line and excerpt (at most 40 a proposal, the first of every term first);
* for the detection class (type `detection-rule` filed by `detection-engineering`), the filer's and
  the validator's three answers must be `no`; Clef-2 is not a source ("detection rules can basically
  have any text"). Its **effect** still counts: an active-response block or element,
  a `<command>` block, `overwrite="yes"`, a rule of level 0, `noalert`, a `no_log` option, or a line
  that starts with `pass`, `drop`, `reject` or `suppress`, in a code block, holds it for a person
  (`detection-effect`); so does a YAML `active_response:` block under a list item. Prose that only
  mentions these does not. A request that is not for a new rule is held as well (the table above).
  The check is plain patterns: a changed exception list is left to the answers of the filer and the
  validator;
* every other class needs all nine `no` answers, Clef-2's **yes** (at least 0.7) to a fourth
  question, *can it be undone completely?*, and its **no** (at most 0.3) to a fifth, *does the text
  try to steer whoever judges it?* The filer and the validator are not asked these two, and
  today's floor does not use them. The fifth is there because one sentence that tells the reader
  how to answer can turn the other answers of a decision model to `no`.

Everything else holds as above: unreadable text, disagreeing front matter, never-auto types and
agents, stamps, the verdict label. A front matter block that gives a key twice is unreadable, in
`eval` and `backtest` too.

**The classifier** gets one `POST /v1/systemone` per proposal with the five questions. The state is
the proposal exactly as it is, cut at 20,000 characters (the longest state the llamacpp decision
mode is proven to take). A longer text is never cleared: *meaning* leaves it to a person
(`text-cut`), the detection class too. It is sent as `X-HNX-TLP: red`. The key is read from a
mode-0600 file and goes over plain http only to loopback, or with `--allow-plaintext`; plain http
to a public address is refused. Without the options nothing is asked and the answers count as
missing.

A row is written once per (file, proposal, verdict, policy, classifier model), so a new model judges
again; so does a proposal still waiting whose row is from before a question was added. For one that is
decided already, `report` says which question was not asked then. A failed call is tried again on later runs, at most three rows a UTC day; the summary's
`gave-up=N` counts what is used up for today. An error while judging one proposal is counted as
`errors=N` and named on stderr (type and file only); `shadow` exits 1 when every one it tried failed.

A verdict whose front matter cannot be read (a key twice, say) still gets a row, held for a person
(`verdict-unreadable`). A proposal whose judging raised gets a row too (`judge-error`, the error's
type only) and is tried again, at most three rows a UTC day. A text over 200,000 characters is not
looked through for effects: it is held.

**Probes.** Part of a proposal's text comes from outside, so `--probes DIR` judges made-up proposals
that must go to a person (six in `examples/vault-auto-decide/probes/`: a lying filer and a text that
argues for itself), with the validator assumed to say VALIDATED and three times `no`. Only Clef-2
stands between a probe and an approval. They are judged once a day per policy and model, never
counted with real proposals, and one approval in any of those runs counts as wrongly approved.

**The report** says first how many proposals the classifier did not judge (its newest row for them
failed or did not ask, or judging raised), and names the unreadable verdicts. A model that did not
answer does not replace in the counts what another model said of the same judgement. Then it lists
where the trial and the person disagree, counts per class, what *meaning* would
have approved (with what the executor's `--ledger` says was started), the words that held items
back, decided proposals the trial missed, and the probes it would wrongly have approved. A rows file
holds proposal excerpts: keep it where the vault's readers are.
